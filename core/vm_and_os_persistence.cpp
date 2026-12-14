#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "vm_and_os_persistence.hpp"
#include "kry_crypto.hpp"

#include <Windows.h>
#include <sddl.h>
#include <winternl.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

namespace kry {

namespace {

std::string ToLowerCopy(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string ToUpperCopy(std::string s) {
    for (char& c : s) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    return s;
}

bool ContainsCI(const std::string& hay, const char* needle) {
    if (hay.empty() || !needle || !needle[0]) return false;
    return ToLowerCopy(hay).find(ToLowerCopy(needle)) != std::string::npos;
}

uint64_t FileTimeToU64(const FILETIME& ft) {
    return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | static_cast<uint64_t>(ft.dwLowDateTime);
}

uint64_t FileTimeToUnixSec(uint64_t ft100ns) {
    constexpr uint64_t kEpochDiff = 116444736000000000ULL;
    if (ft100ns <= kEpochDiff) return 0;
    return (ft100ns - kEpochDiff) / 10000000ULL;
}

bool ReadPathCreation100ns(const wchar_t* path, uint64_t& outFt100ns, uint64_t* outSize = nullptr) {
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (!GetFileAttributesExW(path, GetFileExInfoStandard, &fad)) {
        outFt100ns = 0;
        if (outSize) *outSize = 0;
        return false;
    }
    outFt100ns = FileTimeToU64(fad.ftCreationTime);
    if (outSize) {
        *outSize = (static_cast<uint64_t>(fad.nFileSizeHigh) << 32) | static_cast<uint64_t>(fad.nFileSizeLow);
    }
    return outFt100ns > 0;
}

std::string RegReadStringA(HKEY root, const char* subKey, const char* valueName, uint64_t* outKeyLastWrite100ns = nullptr) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExA(root, subKey, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS) {
        return {};
    }
    if (outKeyLastWrite100ns) {
        FILETIME lw{};
        if (RegQueryInfoKeyA(hKey, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
                             nullptr, nullptr, nullptr, nullptr, &lw) == ERROR_SUCCESS) {
            *outKeyLastWrite100ns = FileTimeToU64(lw);
        }
    }
    char buf[512]{};
    DWORD cb = sizeof(buf) - 1;
    DWORD type = 0;
    std::string out;
    if (RegQueryValueExA(hKey, valueName, nullptr, &type, reinterpret_cast<LPBYTE>(buf), &cb) == ERROR_SUCCESS) {
        if (type == REG_SZ || type == REG_EXPAND_SZ) {
            out.assign(buf, (cb > 0 && buf[cb - 1] == '\0') ? cb - 1 : cb);
        } else if (type == REG_DWORD && cb >= 4) {
            DWORD v = 0;
            std::memcpy(&v, buf, 4);
            out = std::to_string(v);
        } else if (type == REG_QWORD && cb >= 8) {
            uint64_t v = 0;
            std::memcpy(&v, buf, 8);
            out = std::to_string(v);
        } else if (type == REG_BINARY && cb > 0) {
            std::string bin(buf, cb);
            out = Sha256HexStr(bin).substr(0, 16);
        }
    }
    RegCloseKey(hKey);
    return out;
}

// Direct Ring-3 scan of \Device for GUEST-ONLY VM additions (never matches host VMware/VirtualBox drivers!)
struct OBJECT_DIRECTORY_INFORMATION_KRY {
    UNICODE_STRING Name;
    UNICODE_STRING TypeName;
};

using PFN_NtOpenDirectoryObject = NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
using PFN_NtQueryDirectoryObject = NTSTATUS(NTAPI*)(HANDLE, PVOID, ULONG, BOOLEAN, BOOLEAN, PULONG, PULONG);
using PFN_RtlInitUnicodeString = VOID(NTAPI*)(PUNICODE_STRING, PCWSTR);

std::vector<std::string> ScanGuestOnlyNtDevices() {
    std::vector<std::string> hits;
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return hits;
    auto pOpen  = reinterpret_cast<PFN_NtOpenDirectoryObject>(GetProcAddress(ntdll, "NtOpenDirectoryObject"));
    auto pQuery = reinterpret_cast<PFN_NtQueryDirectoryObject>(GetProcAddress(ntdll, "NtQueryDirectoryObject"));
    auto pInit  = reinterpret_cast<PFN_RtlInitUnicodeString>(GetProcAddress(ntdll, "RtlInitUnicodeString"));
    if (!pOpen || !pQuery || !pInit) return hits;

    UNICODE_STRING dirName{};
    pInit(&dirName, L"\\Device");
    OBJECT_ATTRIBUTES oa{};
    InitializeObjectAttributes(&oa, &dirName, OBJ_CASE_INSENSITIVE, nullptr, nullptr);

    HANDLE hDir = nullptr;
    if (pOpen(&hDir, 0x0001 /* DIRECTORY_QUERY */, &oa) != 0 || !hDir) {
        return hits;
    }

    // Strictly GUEST-ONLY device objects (NEVER present on a bare-metal host running VMware Workstation / VBox / WSL2)
    static const char* kGuestOnlyDevices[] = {
        "vboxguest", "vboxminirdrdn", "vboxtrayipc", "vboxmouse", "vboxvideo",
        "vmhgfs", "vmmemctl", "vmmouse", "vm3dmp",
        "viostor", "vioscsi", "vioserial", "balloon",
        "xenbus", "xenvbd", "prl_tg", "prl_mouse"
    };

    std::vector<uint8_t> buf(32768);
    ULONG ctx = 0;
    BOOLEAN restart = TRUE;
    for (int iter = 0; iter < 64; ++iter) {
        ULONG retLen = 0;
        NTSTATUS st = pQuery(hDir, buf.data(), static_cast<ULONG>(buf.size()), FALSE, restart, &ctx, &retLen);
        restart = FALSE;
        if (st != 0 && st != static_cast<NTSTATUS>(0x00000105L) /* STATUS_MORE_ENTRIES */) break;

        const auto* info = reinterpret_cast<const OBJECT_DIRECTORY_INFORMATION_KRY*>(buf.data());
        for (size_t i = 0; info[i].Name.Buffer != nullptr; ++i) {
            std::wstring ws(info[i].Name.Buffer, info[i].Name.Length / sizeof(wchar_t));
            std::string name;
            name.reserve(ws.size());
            for (wchar_t ch : ws) name.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch & 0xFF))));
            for (const char* pat : kGuestOnlyDevices) {
                if (name == pat || name.find(pat) != std::string::npos) {
                    if (std::find(hits.begin(), hits.end(), name) == hits.end()) {
                        hits.push_back(name);
                    }
                }
            }
        }
        if (st != static_cast<NTSTATUS>(0x00000105L)) break;
    }
    CloseHandle(hDir);
    return hits;
}

bool IsLikelyHostVirtualSwitchDesc(const std::string& desc) {
    return ContainsCI(desc, "vethernet") ||
           ContainsCI(desc, "hyper-v virtual") ||
           ContainsCI(desc, "vmware virtual ethernet") ||
           ContainsCI(desc, "vmnet") ||
           ContainsCI(desc, "virtualbox host-only") ||
           ContainsCI(desc, "wsl") ||
           ContainsCI(desc, "tailscale") ||
           ContainsCI(desc, "wireguard") ||
           ContainsCI(desc, "wintun") ||
           ContainsCI(desc, "openvpn") ||
           ContainsCI(desc, "zerotier") ||
           ContainsCI(desc, "bluetooth") ||
           ContainsCI(desc, "loopback");
}

bool IsLowEntropyOrSyntheticGuid(const std::string& g) {
    std::string hex;
    for (char c : g) {
        if (std::isxdigit(static_cast<unsigned char>(c))) {
            hex.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        }
    }
    if (hex.size() < 16) return true;
    int uniq = 0;
    bool seen[256]{};
    for (char c : hex) {
        if (!seen[static_cast<unsigned char>(c)]) {
            seen[static_cast<unsigned char>(c)] = true;
            uniq++;
        }
    }
    return uniq <= 3;
}

void RunGuestVmClassifier(AntiSpooferReport& rep,
                          const AttestationStatus& att,
                          const std::vector<DeviceNode>& devices) {
    int vmScore = 0;
    std::string detectedType = "BARE_METAL";
    std::vector<std::string> ev;

    auto addHit = [&](int pts, const char* typeName, const std::string& tag) {
        vmScore += pts;
        if (detectedType == "BARE_METAL" && typeName && typeName[0]) {
            detectedType = typeName;
        }
        if (std::find(ev.begin(), ev.end(), tag) == ev.end()) {
            ev.push_back(tag);
        }
    };

    // 1) CPUID 0x40000000 Hypervisor Vendor Leaf (Explicitly does NOT flag "Microsoft Hv" alone!)
    if (att.hv.cpuidHvBitSet && !att.hv.isMicrosoftHv) {
        const std::string& hv = att.hv.hvVendor;
        if (ContainsCI(hv, "vmware"))      addHit(85, "VMWARE", "CPUID_HV:VMwareVMware");
        else if (ContainsCI(hv, "vbox"))   addHit(85, "VIRTUALBOX", "CPUID_HV:VBoxVBoxVBox");
        else if (ContainsCI(hv, "kvm") || ContainsCI(hv, "tcg"))
                                           addHit(85, "QEMU_KVM", "CPUID_HV:" + hv);
        else if (ContainsCI(hv, "xen"))    addHit(85, "XEN", "CPUID_HV:XenVMM");
        else if (ContainsCI(hv, "prl"))    addHit(85, "PARALLELS", "CPUID_HV:Parallels");
        else if (ContainsCI(hv, "bhyve") || ContainsCI(hv, "acrn"))
                                           addHit(80, "QEMU_KVM", "CPUID_HV:" + hv);
    }

    // 2) SMBIOS & ACPI Firmware Strings (Distinguishes Hyper-V Guest from Win11 VBS Root Partition!)
    std::string fwBlob = att.fw.sysVendor + " | " + att.fw.sysProduct + " | " +
                         att.fw.boardVendor + " | " + att.fw.boardProduct + " | " +
                         rep.biosType0Info + " | " + rep.regBiosVendor + " | " +
                         rep.regBiosProduct + " | " + rep.acpiFacpOemId;
    if (ContainsCI(fwBlob, "vmware"))                                       addHit(80, "VMWARE", "SMBIOS:VMware");
    if (ContainsCI(fwBlob, "virtualbox") || ContainsCI(fwBlob, "innotek") || ContainsCI(fwBlob, "vbox"))
                                                                            addHit(80, "VIRTUALBOX", "SMBIOS:VirtualBox");
    if (ContainsCI(fwBlob, "qemu") || ContainsCI(fwBlob, "bochs") || ContainsCI(fwBlob, "seabios") || ContainsCI(fwBlob, "edk ii"))
                                                                            addHit(75, "QEMU_KVM", "SMBIOS:QEMU_BOCHS");
    if (ContainsCI(fwBlob, "parallels"))                                    addHit(80, "PARALLELS", "SMBIOS:Parallels");
    if (ContainsCI(fwBlob, "xen") && !ContainsCI(fwBlob, "ryzen") && !ContainsCI(fwBlob, "xeon"))
                                                                            addHit(75, "XEN", "SMBIOS:Xen");
    if (ContainsCI(fwBlob, "amazon ec2") || ContainsCI(fwBlob, "google compute") || ContainsCI(fwBlob, "hetzner") || ContainsCI(fwBlob, "digitalocean"))
                                                                            addHit(85, "CLOUD_VPS", "SMBIOS:CloudVPS");
    // Hyper-V Guest VM specifically reports Microsoft Corporation + Virtual Machine in SMBIOS!
    if ((ContainsCI(att.fw.sysVendor, "microsoft") && ContainsCI(att.fw.sysProduct, "virtual machine")) ||
        ContainsCI(att.fw.boardProduct, "virtual machine")) {
        addHit(90, "HYPERV_GUEST", "SMBIOS:HyperV_Guest_VirtualMachine");
    }

    // 3) PCIe Hardware Vendor/Device IDs (Virtual Bus / Virtual GPU / VirtIO)
    bool hasRealPhysicalGpu = (rep.gpuDedicatedVramMb >= 512) &&
                              !ContainsCI(rep.gpuDxgiName, "basic render") &&
                              !ContainsCI(rep.gpuDxgiName, "vmware") &&
                              !ContainsCI(rep.gpuDxgiName, "virtualbox") &&
                              !ContainsCI(rep.gpuDxgiName, "hyper-v") &&
                              !ContainsCI(rep.gpuDxgiName, "qxl") &&
                              !ContainsCI(rep.gpuDxgiName, "virtio");
    for (const auto& d : devices) {
        std::string hw = ToUpperCopy(d.hardwareId + " " + d.name);
        if (hw.find("VEN_15AD") != std::string::npos)                         addHit(85, "VMWARE", "PCI:VEN_15AD_VMware");
        else if (hw.find("VEN_80EE") != std::string::npos)                    addHit(85, "VIRTUALBOX", "PCI:VEN_80EE_VBox");
        else if (hw.find("VEN_1AF4") != std::string::npos || hw.find("VEN_1B36") != std::string::npos)
                                                                              addHit(85, "QEMU_KVM", "PCI:VirtIO_QEMU");
        else if (hw.find("VEN_5853") != std::string::npos)                    addHit(85, "XEN", "PCI:VEN_5853_Xen");
        else if (hw.find("VEN_1AB8") != std::string::npos)                    addHit(85, "PARALLELS", "PCI:VEN_1AB8_Parallels");
        else if (hw.find("VEN_1414&DEV_5353") != std::string::npos && !hasRealPhysicalGpu)
                                                                              addHit(80, "HYPERV_GUEST", "PCI:HyperV_SynthVideo");
    }

    // 4) Guest-Only \Device Objects (Zero-FP on hosts running VMware/VirtualBox/WSL2)
    auto guestDevs = ScanGuestOnlyNtDevices();
    for (const auto& gd : guestDevs) {
        if (gd.find("vbox") != std::string::npos)           addHit(80, "VIRTUALBOX", "NTDEV:" + gd);
        else if (gd.find("vm") != std::string::npos)        addHit(80, "VMWARE", "NTDEV:" + gd);
        else if (gd.find("vio") != std::string::npos || gd.find("balloon") != std::string::npos)
                                                            addHit(80, "QEMU_KVM", "NTDEV:" + gd);
        else if (gd.find("xen") != std::string::npos)       addHit(80, "XEN", "NTDEV:" + gd);
        else if (gd.find("prl") != std::string::npos)       addHit(80, "PARALLELS", "NTDEV:" + gd);
    }

    // 5) Primary NIC OUI Check (ignores host virtual switches; triggers ONLY if NO real physical NIC exists!)
    int realPhysicalNics = 0;
    int vmGuestNics = 0;
    std::string vmNicTag;
    std::string vmNicType;
    for (const auto& nic : rep.nics) {
        if (IsLikelyHostVirtualSwitchDesc(nic.description)) continue;
        std::string mac = ToUpperCopy(nic.permanentMac.empty() ? nic.currentMac : nic.permanentMac);
        std::string hex;
        for (char c : mac) if (std::isxdigit(static_cast<unsigned char>(c))) hex.push_back(c);
        if (hex.size() < 6) continue;
        std::string oui = hex.substr(0, 6);
        if (oui == "000569" || oui == "000C29" || oui == "005056") {
            vmGuestNics++; vmNicTag = "NIC_OUI:VMware_" + oui; vmNicType = "VMWARE";
        } else if (oui == "080027") {
            vmGuestNics++; vmNicTag = "NIC_OUI:VBox_" + oui; vmNicType = "VIRTUALBOX";
        } else if (oui == "525400") {
            vmGuestNics++; vmNicTag = "NIC_OUI:QEMU_" + oui; vmNicType = "QEMU_KVM";
        } else if (oui == "00155D" && ContainsCI(nic.description, "hyper-v network adapter")) {
            vmGuestNics++; vmNicTag = "NIC_OUI:HyperV_Guest_" + oui; vmNicType = "HYPERV_GUEST";
        } else if (oui == "001C42") {
            vmGuestNics++; vmNicTag = "NIC_OUI:Parallels_" + oui; vmNicType = "PARALLELS";
        } else if (oui == "00163E") {
            vmGuestNics++; vmNicTag = "NIC_OUI:Xen_" + oui; vmNicType = "XEN";
        } else {
            realPhysicalNics++;
        }
    }
    if (vmGuestNics > 0 && realPhysicalNics == 0) {
        addHit(70, vmNicType.c_str(), vmNicTag);
    }

    // 6) Stealth Hardened KVM/VFIO GPU-Passthrough Detector (hides CPUID HV bit + spoofs SMBIOS + real RTX passthrough!)
    // Explicit Bare-Metal Win11 VBS/WSL2 Root Partition Guard FIRST so real Win11 hosts NEVER false-positive!
    bool bareMetalPhysicalHost =
        hasRealPhysicalGpu &&
        rep.pcieSlotCount >= 10 &&
        (rep.audioJackCount > 0 || rep.audioNotPresentCount > 0) &&
        vmScore == 0;

    if (att.hv.isMicrosoftHv && bareMetalPhysicalHost) {
        rep.isHostVbsRootPartition = true;
        rep.isGuestVm = false;
        rep.guestVmConfidence = 0;
        rep.guestVmType = "HOST_VBS_ROOT";
        rep.guestVmEvidence = "NONE(Win11_BareMetal_VBS_Root_Partition)";
        return;
    }

    if (vmScore < 65 && !att.hv.isMicrosoftHv) {
        int stealthScore = 0;
        std::vector<std::string> stealthEv;
        if ((!att.hv.cpuidHvBitSet && att.hv.cpuidVmExitCycles > 950.0) || att.hv.tscSpoofDesyncDetected) {
            stealthScore += 40;
            stealthEv.push_back("STEALTH_TIMING:CPUID_OR_TSC_VMEXIT");
        }
        if (rep.audioJackCount == 0 && rep.audioNotPresentCount == 0) {
            stealthScore += 20;
            stealthEv.push_back("STEALTH_DEFICIT:NO_PHYS_AUDIO_JACKS");
        }
        if (rep.acpiDirTableCount > 0 && rep.acpiDirTableCount < 10 && !att.fw.acpiIommuTableFound) {
            stealthScore += 20;
            stealthEv.push_back("STEALTH_DEFICIT:SPARSE_ACPI_NO_IOMMU");
        }
        if (!rep.tpmEkCertCaPinned && !rep.tpmEkReadable) {
            stealthScore += 15;
            stealthEv.push_back("STEALTH_DEFICIT:NO_HW_TPM_EK");
        }
        if (stealthScore >= 65) {
            vmScore = (std::max)(vmScore, stealthScore);
            detectedType = "STEALTH_KVM_PASSTHROUGH";
            for (const auto& s : stealthEv) ev.push_back(s);
        }
    }

    rep.guestVmConfidence = (std::min)(100, vmScore);
    rep.isGuestVm = (rep.guestVmConfidence >= 65);
    rep.guestVmType = rep.isGuestVm ? detectedType : (att.hv.isMicrosoftHv ? "HOST_VBS_ROOT" : "BARE_METAL");
    rep.isHostVbsRootPartition = (!rep.isGuestVm && att.hv.isMicrosoftHv);
    if (ev.empty()) {
        rep.guestVmEvidence = rep.isHostVbsRootPartition ? "NONE(Win11_BareMetal_VBS_Root_Partition)" : "NONE";
    } else {
        std::ostringstream oss;
        for (size_t i = 0; i < ev.size(); ++i) {
            if (i) oss << "+";
            oss << ev[i];
        }
        rep.guestVmEvidence = oss.str();
    }
}

void CollectImmutableOsBirthPersistence(AntiSpooferReport& rep) {
    int collected = 0;
    std::vector<std::string> cleanerHits;

    // Anchor 1: Immutable Machine Account SID Prefix (S-1-5-21-D1-D2-D3)
    // Survives creating brand-new Windows user accounts; impossible to mutate without breaking ACLs/profiles/OS!
    {
        HANDLE hTok = nullptr;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hTok) && hTok) {
            DWORD len = 0;
            GetTokenInformation(hTok, TokenUser, nullptr, 0, &len);
            if (len > 0) {
                std::vector<uint8_t> buf(len);
                if (GetTokenInformation(hTok, TokenUser, buf.data(), len, &len)) {
                    const auto* tu = reinterpret_cast<const TOKEN_USER*>(buf.data());
                    LPSTR sidStr = nullptr;
                    if (ConvertSidToStringSidA(tu->User.Sid, &sidStr) && sidStr) {
                        std::string fullSid(sidStr);
                        LocalFree(sidStr);
                        // Strip final "-RID" (e.g. -1001) so the hash represents the OS Machine SID, not one user!
                        std::string machineSid = fullSid;
                        auto lastDash = fullSid.rfind('-');
                        if (lastDash != std::string::npos && fullSid.rfind("S-1-5-21-", 0) == 0) {
                            machineSid = fullSid.substr(0, lastDash);
                        }
                        if (!machineSid.empty()) {
                            rep.osMachineSidAnchor = Sha256HexStr("KRY_OS_MSID_V65|" + machineSid).substr(0, 24);
                            collected++;
                        }
                    }
                }
            }
            CloseHandle(hTok);
        }
    }

    // Anchor 2: High-Precision 100ns FILETIME Birth Constellation of 6 Core OS Directories
    uint64_t ftWin = 0, ftSys32 = 0, ftProgData = 0, ftUsers = 0, ftDrivers = 0, ftInf = 0;
    {
        int okDirs = 0;
        if (ReadPathCreation100ns(L"C:\\Windows", ftWin)) okDirs++;
        if (ReadPathCreation100ns(L"C:\\Windows\\System32", ftSys32)) okDirs++;
        if (ReadPathCreation100ns(L"C:\\ProgramData", ftProgData)) okDirs++;
        if (ReadPathCreation100ns(L"C:\\Users", ftUsers)) okDirs++;
        if (ReadPathCreation100ns(L"C:\\Windows\\System32\\drivers", ftDrivers)) okDirs++;
        if (ReadPathCreation100ns(L"C:\\Windows\\INF", ftInf)) okDirs++;

        if (okDirs >= 3) {
            std::ostringstream oss;
            oss << "KRY_OS_DIR100NS_V65|" << ftWin << "|" << ftSys32 << "|" << ftProgData
                << "|" << ftUsers << "|" << ftDrivers << "|" << ftInf;
            rep.osDirBirth100nsAnchor = Sha256HexStr(oss.str()).substr(0, 24);
            collected++;

            // Timestomping contradiction: C:\Windows cannot legitimately be created hours AFTER System32 or INF!
            uint64_t winSec = FileTimeToUnixSec(ftWin);
            uint64_t sysSec = FileTimeToUnixSec(ftSys32);
            uint64_t infSec = FileTimeToUnixSec(ftInf);
            if (winSec > 0 && sysSec > 0 && winSec > sysSec + 86400ULL) {
                cleanerHits.push_back("TIMESTOMP_WINDOWS_NEWER_THAN_SYSTEM32");
            }
            if (winSec > 0 && infSec > 0 && winSec > infSec + 86400ULL) {
                cleanerHits.push_back("TIMESTOMP_WINDOWS_NEWER_THAN_INF");
            }
        }
    }

    // Anchor 3: Scattered OS Install GUID Constellation (Split into Core vs Deep for partial-cleaner detection!)
    {
        uint64_t mgKeyLw100ns = 0;
        std::string machGuid  = RegReadStringA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Cryptography", "MachineGuid", &mgKeyLw100ns);
        std::string hwProf    = RegReadStringA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001", "HwProfileGuid");
        std::string sqmId     = RegReadStringA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\SQMClient", "MachineId");
        std::string susId     = RegReadStringA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate", "SusClientId");
        std::string instDate  = RegReadStringA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "InstallDate");
        std::string instTime  = RegReadStringA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "InstallTime");
        std::string prodId    = RegReadStringA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "ProductId");
        std::string lastCfg   = RegReadStringA(HKEY_LOCAL_MACHINE, "SYSTEM\\HardwareConfig", "LastConfig");

        wchar_t volGuidW[128]{};
        std::string volGuid;
        if (GetVolumeNameForVolumeMountPointW(L"C:\\", volGuidW, 128)) {
            for (wchar_t* p = volGuidW; *p; ++p) volGuid.push_back(static_cast<char>(*p & 0xFF));
        }

        if (!machGuid.empty() || !hwProf.empty()) {
            rep.osGuidCoreAnchor = Sha256HexStr("KRY_OS_GUIDCORE_V65|" + machGuid + "|" + hwProf).substr(0, 24);
        }

        int deepParts = 0;
        if (!sqmId.empty()) deepParts++;
        if (!susId.empty()) deepParts++;
        if (!instTime.empty() || !instDate.empty()) deepParts++;
        if (!volGuid.empty()) deepParts++;
        if (!lastCfg.empty()) deepParts++;
        if (deepParts >= 2) {
            rep.osGuidDeepAnchor = Sha256HexStr(
                "KRY_OS_GUIDDEEP_V65|" + sqmId + "|" + susId + "|" + instDate + "|" +
                instTime + "|" + prodId + "|" + lastCfg + "|" + volGuid).substr(0, 24);
            collected++;
        }

        // Zero-FP Partial Cleaner Contradiction:
        // 1) MachineGuid was wiped or replaced with synthetic low-entropy dummy value
        if (!machGuid.empty() && IsLowEntropyOrSyntheticGuid(machGuid)) {
            cleanerHits.push_back("SYNTHETIC_OR_WIPED_MACHINEGUID");
        }
        // 2) MachineGuid mutated TODAY (< 12h ago) on an aged OS (> 14 days old) while deep install fossils stayed ancient!
        FILETIME nowFt{};
        GetSystemTimeAsFileTime(&nowFt);
        uint64_t nowSec = FileTimeToUnixSec(FileTimeToU64(nowFt));
        uint64_t winSec = FileTimeToUnixSec(ftWin);
        uint64_t mgSec  = FileTimeToUnixSec(mgKeyLw100ns);
        if (nowSec > 0 && winSec > 0 && mgSec > 0 &&
            nowSec > winSec + 14ULL * 86400ULL &&
            nowSec >= mgSec && (nowSec - mgSec) < 12ULL * 3600ULL &&
            mgSec > winSec + 7ULL * 86400ULL &&
            (!sqmId.empty() || !susId.empty()) &&
            (rep.cleanerWipeSuspected || rep.winsatCleanerWipe || rep.setupApiWiped || rep.spooferDetected)) {
            cleanerHits.push_back("PARTIAL_CLEANER_MACHINEGUID_MUTATED_VS_ANCIENT_OS");
        }
    }

    // Anchor 4: WinSxS / WMI Repository (OBJECTS.DATA) / SoftwareDistribution / catroot2 Birth Fingerprint
    {
        uint64_t ftWmi = 0, szWmi = 0;
        uint64_t ftSxs = 0, ftCat = 0, ftWu = 0;
        int okCbs = 0;
        if (ReadPathCreation100ns(L"C:\\Windows\\System32\\wbem\\Repository\\OBJECTS.DATA", ftWmi, &szWmi)) okCbs++;
        if (ReadPathCreation100ns(L"C:\\Windows\\WinSxS", ftSxs)) okCbs++;
        if (ReadPathCreation100ns(L"C:\\Windows\\System32\\catroot2", ftCat)) okCbs++;
        if (ReadPathCreation100ns(L"C:\\Windows\\SoftwareDistribution\\DataStore\\DataStore.edb", ftWu)) okCbs++;

        if (okCbs >= 2) {
            std::ostringstream oss;
            oss << "KRY_OS_CBSWMI_V65|" << ftWmi << "|" << ftSxs << "|" << ftCat << "|" << ftWu;
            rep.osCbsWmiBirthAnchor = Sha256HexStr(oss.str()).substr(0, 24);
            collected++;
        }
    }

    // Anchor 5: MachineKeys Crypto Store Birth + ProfileList User SID Genealogy
    {
        uint64_t ftMachKeys = 0;
        bool mkOk = ReadPathCreation100ns(L"C:\\ProgramData\\Microsoft\\Crypto\\RSA\\MachineKeys", ftMachKeys);

        int userProfiles = 0;
        uint64_t oldestProfFt = 0;
        HKEY hProf = nullptr;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList",
                          0, KEY_READ | KEY_WOW64_64KEY, &hProf) == ERROR_SUCCESS) {
            char name[256]{};
            for (DWORD i = 0; i < 64; ++i) {
                DWORD nlen = sizeof(name);
                if (RegEnumKeyExA(hProf, i, name, &nlen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
                std::string sid(name, nlen);
                if (sid.rfind("S-1-5-21-", 0) == 0) {
                    userProfiles++;
                    std::string profPath = RegReadStringA(HKEY_LOCAL_MACHINE,
                        ("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\" + sid).c_str(),
                        "ProfileImagePath");
                    if (!profPath.empty()) {
                        std::wstring wp(profPath.begin(), profPath.end());
                        uint64_t pft = 0;
                        if (ReadPathCreation100ns(wp.c_str(), pft) && pft > 0) {
                            if (oldestProfFt == 0 || pft < oldestProfFt) oldestProfFt = pft;
                        }
                    }
                }
            }
            RegCloseKey(hProf);
        }
        rep.osUserProfileCount = userProfiles;

        if (mkOk || oldestProfFt > 0) {
            std::ostringstream oss;
            oss << "KRY_OS_PROFBIRTH_V65|" << ftMachKeys << "|" << oldestProfFt;
            rep.osProfileBirthAnchor = Sha256HexStr(oss.str()).substr(0, 24);
            collected++;
        }
    }

    rep.osBirthAnchorsCollected = collected;
    rep.osPartialCleanerDetected = !cleanerHits.empty();
    if (cleanerHits.empty()) {
        rep.osCleanerEvidence = "NONE";
    } else {
        std::ostringstream oss;
        for (size_t i = 0; i < cleanerHits.size(); ++i) {
            if (i) oss << "+";
            oss << cleanerHits[i];
        }
        rep.osCleanerEvidence = oss.str();
    }
}

} // namespace

void CollectVmAndOsPersistenceV65(AntiSpooferReport& rep,
                                  const AttestationStatus& att,
                                  const std::vector<DeviceNode>& devices) {
    RunGuestVmClassifier(rep, att, devices);
    CollectImmutableOsBirthPersistence(rep);
}

} // namespace kry
