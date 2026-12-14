#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include "atlas_v12.hpp"
#include "kry_obf_strings.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace kry {
namespace {

std::string ToLowerV12(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
    }
    return s;
}

std::string CleanSerialV12(const std::string& s) {
    std::string out;
    for (char c : s) {
        if (c != ' ' && c != '\t' && c != '\r' && c != '\n') out.push_back(c);
    }
    return out;
}

double ShannonEntropyStr(const std::string& s) {
    if (s.empty()) return 0.0;
    int cnt[256]{};
    for (unsigned char c : s) cnt[c]++;
    double h = 0.0;
    const double inv = 1.0 / static_cast<double>(s.size());
    for (int i = 0; i < 256; ++i) {
        if (cnt[i] == 0) continue;
        double p = static_cast<double>(cnt[i]) * inv;
        h -= p * std::log2(p);
    }
    return h;
}

// =========================================================================
// 1. Disk-Backed Ring-3 HWID API Inline-Hook Integrity Scanner (Zero-FP!)
//    Compares first 12 bytes of loaded Win32/NT HWID APIs against clean PE
//    bytes on disk in C:\Windows\System32\ — catches MinHook/Detours/Trampolines!
// =========================================================================
bool ReadDiskExportPrologue(const std::wstring& dllDiskPath, const char* funcName, uint8_t outBytes[12]) {
    std::ifstream f(dllDiskPath, std::ios::binary);
    if (!f.is_open()) return false;
    f.seekg(0, std::ios::end);
    auto fsz = static_cast<size_t>(f.tellg());
    if (fsz < sizeof(IMAGE_DOS_HEADER) || fsz > 32 * 1024 * 1024) return false;
    f.seekg(0, std::ios::beg);
    std::vector<uint8_t> img(fsz);
    if (!f.read(reinterpret_cast<char*>(img.data()), static_cast<std::streamsize>(fsz))) return false;

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(img.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > fsz) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(img.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return false;

    auto rvaToOff = [&](DWORD rva) -> size_t {
        const auto* sec = IMAGE_FIRST_SECTION(nt);
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            DWORD va = sec[i].VirtualAddress;
            DWORD sz = (std::max)(sec[i].Misc.VirtualSize, sec[i].SizeOfRawData);
            if (rva >= va && rva < va + sz) {
                size_t off = static_cast<size_t>(sec[i].PointerToRawData) + static_cast<size_t>(rva - va);
                return (off < fsz) ? off : 0;
            }
        }
        return 0;
    };

    const auto& expDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (expDir.VirtualAddress == 0 || expDir.Size == 0) return false;
    size_t expOff = rvaToOff(expDir.VirtualAddress);
    if (expOff == 0 || expOff + sizeof(IMAGE_EXPORT_DIRECTORY) > fsz) return false;
    const auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(img.data() + expOff);

    size_t namesOff = rvaToOff(exp->AddressOfNames);
    size_t ordsOff  = rvaToOff(exp->AddressOfNameOrdinals);
    size_t funcsOff = rvaToOff(exp->AddressOfFunctions);
    if (!namesOff || !ordsOff || !funcsOff) return false;

    const auto* names = reinterpret_cast<const DWORD*>(img.data() + namesOff);
    const auto* ords  = reinterpret_cast<const WORD*>(img.data() + ordsOff);
    const auto* funcs = reinterpret_cast<const DWORD*>(img.data() + funcsOff);

    for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
        if (namesOff + (i + 1) * sizeof(DWORD) > fsz) break;
        size_t nOff = rvaToOff(names[i]);
        if (!nOff || nOff >= fsz) continue;
        const char* curName = reinterpret_cast<const char*>(img.data() + nOff);
        if (std::strcmp(curName, funcName) == 0) {
            WORD ord = ords[i];
            if (ord >= exp->NumberOfFunctions) return false;
            DWORD fnRva = funcs[ord];
            // Skip forwarded exports (fnRva inside export directory)
            if (fnRva >= expDir.VirtualAddress && fnRva < expDir.VirtualAddress + expDir.Size) return false;
            size_t fnOff = rvaToOff(fnRva);
            if (!fnOff || fnOff + 12 > fsz) return false;
            std::memcpy(outBytes, img.data() + fnOff, 12);
            return true;
        }
    }
    return false;
}

bool LooksLikeInlineDetourOpcode(const uint8_t live[12], const uint8_t disk[12]) {
    if (std::memcmp(live, disk, 6) == 0) return false;
    // Detect classic MinHook / Detours / Frida / Usermode-Spoofer trampolines ONLY when disk didn't have them!
    if (live[0] == 0xE9 && disk[0] != 0xE9) return true;                                  // JMP rel32
    if (live[0] == 0xEB && disk[0] != 0xEB) return true;                                  // JMP rel8 (hotpatch detour)
    if (live[0] == 0xCC && disk[0] != 0xCC) return true;                                  // INT3 breakpoint hook
    if (live[0] == 0xFF && live[1] == 0x25 && !(disk[0] == 0xFF && disk[1] == 0x25)) return true; // JMP [rip+disp32]
    if (live[0] == 0x48 && live[1] == 0xB8 && !(disk[0] == 0x48 && disk[1] == 0xB8)) return true; // MOV RAX, imm64; JMP RAX
    if (live[0] == 0x49 && live[1] == 0xBB && !(disk[0] == 0x49 && disk[1] == 0xBB)) return true; // MOV R11, imm64
    if (live[0] == 0x68 && live[5] == 0xC3 && disk[0] != 0x68) return true;               // PUSH imm32; RET
    return false;
}

void AuditHwidApiInlineHooks(AntiSpooferReport& rep) {
    struct ApiTarget { const wchar_t* dll; const char* fn; };
    const ApiTarget kTargets[] = {
        { L"ntdll.dll",      "NtQuerySystemInformation" },
        { L"ntdll.dll",      "NtQueryValueKey" },
        { L"ntdll.dll",      "NtDeviceIoControlFile" },
        { L"ntdll.dll",      "NtOpenKeyEx" },
        { L"kernelbase.dll", "GetSystemFirmwareTable" },
        { L"kernelbase.dll", "DeviceIoControl" },
        { L"kernelbase.dll", "GetVolumeInformationW" },
        { L"kernelbase.dll", "RegQueryValueExW" },
        { L"iphlpapi.dll",   "GetAdaptersAddresses" },
        { L"setupapi.dll",   "SetupDiGetDeviceRegistryPropertyW" },
        { L"setupapi.dll",   "SetupDiGetDevicePropertyW" },
        { L"user32.dll",     "QueryDisplayConfig" },
    };

    wchar_t sysDir[MAX_PATH]{};
    GetSystemDirectoryW(sysDir, MAX_PATH);
    std::wstring sysRoot(sysDir);

    int checked = 0, hooked = 0;
    std::vector<std::string> hookedNames;
    for (const auto& t : kTargets) {
        HMODULE hMod = GetModuleHandleW(t.dll);
        if (!hMod) continue;
        FARPROC pFn = GetProcAddress(hMod, t.fn);
        if (!pFn) continue;
        uint8_t diskBytes[12]{};
        std::wstring fullPath = sysRoot + L"\\" + t.dll;
        if (!ReadDiskExportPrologue(fullPath, t.fn, diskBytes)) continue;
        uint8_t liveBytes[12]{};
        std::memcpy(liveBytes, reinterpret_cast<const void*>(pFn), 12);
        checked++;
        if (LooksLikeInlineDetourOpcode(liveBytes, diskBytes)) {
            hooked++;
            hookedNames.push_back(t.fn);
        }
    }
    rep.v12ApisChecked = checked;
    rep.v12ApisInlineHooked = hooked;
    if (hookedNames.empty()) {
        rep.v12HookedApiNames = "NONE";
    } else {
        std::ostringstream os;
        for (size_t i = 0; i < hookedNames.size(); ++i) {
            if (i) os << "+";
            os << hookedNames[i];
        }
        rep.v12HookedApiNames = os.str();
    }
}

// =========================================================================
// 2. Real-World Motherboard OEM Quirk & Vendor Consistency Graph
//    Knows consumer board quirks ("Default string" on Gigabyte/MSI/ASRock = NORMAL!)
//    vs Tier-1 OEMs (Dell/HP/Lenovo NEVER blank!) vs Cross-Vendor DMI flash!
// =========================================================================
std::string MapSubsysVendorHex(const std::string& subsys4) {
    if (subsys4 == "1458") return "Gigabyte";
    if (subsys4 == "1043") return "ASUS";
    if (subsys4 == "1462") return "MSI";
    if (subsys4 == "1849") return "ASRock";
    if (subsys4 == "1028") return "Dell";
    if (subsys4 == "103c") return "HP";
    if (subsys4 == "17aa") return "Lenovo";
    if (subsys4 == "1025") return "Acer";
    if (subsys4 == "1558") return "Clevo";
    if (subsys4 == "10de" || subsys4 == "1002" || subsys4 == "1022" || subsys4 == "8086") return {};
    return {};
}

std::string NormalizeSmbiosOem(const std::string& s) {
    std::string lo = ToLowerV12(s);
    if (lo.find("gigabyte") != std::string::npos) return "Gigabyte";
    if (lo.find("asus") != std::string::npos)     return "ASUS";
    if (lo.find("micro-star") != std::string::npos || lo.find("msi") != std::string::npos) return "MSI";
    if (lo.find("asrock") != std::string::npos)   return "ASRock";
    if (lo.find("dell") != std::string::npos || lo.find("alienware") != std::string::npos) return "Dell";
    if (lo.find("hewlett") != std::string::npos || lo == "hp" || lo.find("hp ") != std::string::npos) return "HP";
    if (lo.find("lenovo") != std::string::npos)   return "Lenovo";
    if (lo.find("acer") != std::string::npos)     return "Acer";
    return "OTHER";
}

bool IsPlaceholderSmbiosStr(const std::string& s) {
    std::string lo = ToLowerV12(s);
    return lo.empty() || lo.find("default string") != std::string::npos ||
           lo.find("to be filled by o.e.m") != std::string::npos ||
           lo.find("system serial") != std::string::npos ||
           lo.find("not specified") != std::string::npos;
}

void AuditMotherboardOemGraph(AntiSpooferReport& rep,
                              const AttestationStatus& att,
                              const std::vector<DeviceNode>& devices) {
    // Vote motherboard SUBSYS vendor across non-GPU PCIe devices (chipset/ISA/HDAudio/LAN/SATA)
    std::map<std::string, int> votes;
    for (const auto& dn : devices) {
        if (dn.category != "PCIe") continue;
        std::string lo = ToLowerV12(dn.hardwareId);
        // Skip discrete GPU (NVIDIA 10DE / AMD display) whose SUBSYS is the GPU AIB vendor, not the motherboard!
        if (lo.find("ven_10de") != std::string::npos) continue;
        auto pos = lo.find("subsys_");
        if (pos != std::string::npos && pos + 15 <= lo.size()) {
            // SUBSYS_XXXXYYYY -> YYYY (last 4 hex chars) is the PCI Subsystem Vendor ID!
            std::string subVend = lo.substr(pos + 11, 4);
            std::string oem = MapSubsysVendorHex(subVend);
            if (!oem.empty()) votes[oem]++;
        }
    }
    std::string boardOem = "UNKNOWN";
    int bestVotes = 0;
    for (const auto& [k, v] : votes) {
        if (v > bestVotes) { bestVotes = v; boardOem = k; }
    }
    if (boardOem == "UNKNOWN" && !rep.pciBoardSubsysVendor.empty()) {
        boardOem = rep.pciBoardSubsysVendor;
    }
    rep.v12DetectedBoardOem = boardOem;

    std::string smbiosOem = NormalizeSmbiosOem(att.fw.sysVendor);
    bool isConsumerDiy = (boardOem == "Gigabyte" || boardOem == "ASUS" || boardOem == "MSI" || boardOem == "ASRock");
    bool isTier1Oem    = (boardOem == "Dell" || boardOem == "HP" || boardOem == "Lenovo");

    bool blankVendorOrSerial = IsPlaceholderSmbiosStr(att.fw.sysVendor) || IsPlaceholderSmbiosStr(att.fw.sysSerial) || IsPlaceholderSmbiosStr(att.fw.boardSerial);
    if (isConsumerDiy && blankVendorOrSerial) {
        // Real-world quirk: Gigabyte/MSI/ASRock/ASUS consumer boards legitimately ship with "Default string" / "To be filled by O.E.M."!
        rep.v12OemQuirkBenign = true;
    }
    if (isTier1Oem && IsPlaceholderSmbiosStr(att.fw.sysVendor) && IsPlaceholderSmbiosStr(att.fw.sysProduct)) {
        // Tier-1 OEM (Dell/HP/Lenovo) with wiped Type 1 vendor+product = EFI/DMI tamper!
        rep.v12Tier1OemBlankDmi = true;
    }
    if (boardOem != "UNKNOWN" && smbiosOem != "OTHER" && boardOem != smbiosOem && bestVotes >= 2) {
        // Motherboard PCIe SUBSYS (e.g. Gigabyte 1458) directly contradicts SMBIOS vendor (e.g. ASUS/MSI/Dell)!
        rep.v12OemVendorConflict = true;
    }
}

// =========================================================================
// 3. Real-World SSD Vendor Serial Grammar Validator (Samsung/WD/Crucial/Kingston/SK Hynix/Toshiba/Sabrent)
// =========================================================================
void AuditStorageSerialGrammar(AntiSpooferReport& rep) {
    int violations = 0;
    std::vector<std::string> notes;

    for (const auto& d : rep.drives) {
        std::string ser = CleanSerialV12(d.ioctlSerial);
        if (ser.empty()) continue;
        std::string prodLo = ToLowerV12(d.ioctlProduct);

        // Check basic hardware serial invariants (Zero-FP on valid OEM/SATA/NVMe drives!)
        bool badLen = (ser.size() < 6 || ser.size() > 36);
        double ent = ShannonEntropyStr(ser);
        bool lowEnt = (ser.size() >= 10 && ent < 1.55);

        // Check for synthetic spoofer patterns (lowercase letters in NVMe serials, forbidden symbols, repeated runs)
        int maxRun = 1, curRun = 1;
        bool hasForbidden = false;
        for (size_t i = 0; i < ser.size(); ++i) {
            unsigned char ch = static_cast<unsigned char>(ser[i]);
            if (i > 0) {
                if (ser[i] == ser[i - 1]) { curRun++; maxRun = (std::max)(maxRun, curRun); }
                else curRun = 1;
            }
            if (!(std::isalnum(ch) || ch == '_' || ch == '-' || ch == '.')) hasForbidden = true;
        }
        bool longRepeat = (maxRun >= 7);

        // Specific known NVMe vendor length checks (generous margins for OEM SKUs like MZALQ256HAJD -> 0% FP!)
        bool vendorViolation = false;
        if (prodLo.find("samsung") != std::string::npos && ser.size() < 10) vendorViolation = true;
        if (prodLo.find("crucial") != std::string::npos && ser.size() < 10) vendorViolation = true;
        if (prodLo.find("wd_black") != std::string::npos && ser.size() < 10) vendorViolation = true;

        if (badLen || lowEnt || hasForbidden || longRepeat || vendorViolation) {
            violations++;
            notes.push_back(d.ioctlProduct + "(len=" + std::to_string(ser.size()) + ",ent=" + std::to_string(ent).substr(0, 4) + ")");
        }
    }
    rep.v12StorageGrammarViolations = violations;
    if (notes.empty()) {
        rep.v12StorageGrammarDetails = "CLEAN";
    } else {
        std::ostringstream os;
        for (size_t i = 0; i < notes.size(); ++i) { if (i) os << "+"; os << notes[i]; }
        rep.v12StorageGrammarDetails = os.str();
    }
}

// =========================================================================
// 4. Physical NIC PCIe Vendor <-> MAC OUI Coherence Audit
// =========================================================================
void AuditNicOuiCoherence(AntiSpooferReport& rep) {
    bool mismatch = false;
    for (const auto& n : rep.nics) {
        std::string dl = ToLowerV12(n.description);
        // Skip virtual/VPN adapters cleanly (Zero-FP!)
        if (dl.find("vmware") != std::string::npos || dl.find("hyper-v") != std::string::npos ||
            dl.find("virtual") != std::string::npos || dl.find("wintun") != std::string::npos ||
            dl.find("wireguard") != std::string::npos || dl.find("tap-") != std::string::npos ||
            dl.find("vpn") != std::string::npos) {
            continue;
        }
        // Check if a known VMware/QEMU/VirtualBox OUI appears on a physical Realtek/Intel/Killer/Broadcom NIC!
        std::string macHex;
        for (char c : n.currentMac) {
            if (std::isxdigit(static_cast<unsigned char>(c))) macHex.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        }
        if (macHex.size() == 12) {
            std::string oui = macHex.substr(0, 6);
            bool isVmOui = (oui == "000c29" || oui == "005056" || oui == "000569" || oui == "080027" || oui == "525400");
            bool isPhysVendor = (dl.find("realtek") != std::string::npos || dl.find("intel") != std::string::npos ||
                                 dl.find("killer") != std::string::npos || dl.find("broadcom") != std::string::npos);
            if (isPhysVendor && isVmOui) mismatch = true;
        }
    }
    rep.v12NicOuiMismatch = mismatch;
}

} // namespace

void CollectHardwareAtlasV12(AntiSpooferReport& rep,
                             const AttestationStatus& att,
                             const std::vector<DeviceNode>& devices) {
    AuditHwidApiInlineHooks(rep);
    AuditMotherboardOemGraph(rep, att, devices);
    AuditStorageSerialGrammar(rep);
    AuditNicOuiCoherence(rep);

    std::vector<std::string> tags;
    if (rep.v12ApisInlineHooked > 0)         tags.push_back("RING3_HWID_API_INLINE_HOOK:" + rep.v12HookedApiNames);
    if (rep.v12OemVendorConflict)            tags.push_back("OEM_SUBSYS_VS_SMBIOS_CONFLICT(" + rep.v12DetectedBoardOem + ")");
    if (rep.v12Tier1OemBlankDmi)             tags.push_back("TIER1_OEM_BLANK_DMI_SPOOF(" + rep.v12DetectedBoardOem + ")");
    if (rep.v12StorageGrammarViolations > 0) tags.push_back("STORAGE_VENDOR_GRAMMAR_VIOLATION");
    if (rep.v12NicOuiMismatch)               tags.push_back("NIC_PCIE_VENDOR_VS_MAC_OUI_SPLIT");

    rep.v12ContradictionCount = static_cast<int>(tags.size());
    if (tags.empty()) {
        rep.v12ContradictionSummary = "NONE";
    } else {
        std::ostringstream os;
        for (size_t i = 0; i < tags.size(); ++i) { if (i) os << "+"; os << tags[i]; }
        rep.v12ContradictionSummary = os.str();
    }
}

// =========================================================================
// 5. 96-d Unified Feature Vector for KryTitanSpoofNetV12 (30M+ CUDA Transformer)
//    16 semantic subsystem groups x 6 features = 96 normalized [0..1] features!
// =========================================================================
std::array<float, 96> BuildTitanFeatureVec96(const AntiSpooferReport& rep,
                                             const AttestationStatus& att,
                                             int legacyDrvCount,
                                             bool ntSplit,
                                             bool hiveAnom) {
    std::array<float, 96> f{};
    auto cl01 = [](double x) -> float {
        return static_cast<float>((std::min)(1.0, (std::max)(0.0, x)));
    };

    // Group 0 [0..5]: SMBIOS & Motherboard OEM Consistency
    f[0] = rep.smbiosLowEntropy ? 1.0f : 0.0f;
    f[1] = (!rep.smbiosMatchesWmi) ? 1.0f : 0.0f;
    f[2] = (!rep.smbiosMatchesReg) ? 1.0f : 0.0f;
    f[3] = rep.v12OemVendorConflict ? 1.0f : 0.0f;
    f[4] = rep.v12Tier1OemBlankDmi ? 1.0f : 0.0f;
    f[5] = rep.v12OemQuirkBenign ? 0.5f : 0.0f; // Explicitly informs ML about benign Gigabyte/MSI/ASRock quirks!

    // Group 1 [6..11]: TPM 2.0 & Crypto Root
    f[6]  = rep.tpmEkReadable ? 1.0f : 0.0f;
    f[7]  = rep.tpmEmulationSuspected ? 1.0f : 0.0f;
    f[8]  = (!rep.pcr1MatchesLiveSmbios) ? 1.0f : 0.0f;
    f[9]  = rep.ftpmResetVsNgcFossilsSplit ? 1.0f : 0.0f;
    f[10] = rep.v11ContraTpmCapAcpiSplit ? 1.0f : 0.0f;
    f[11] = (rep.v11TpmCapHash != "none" && !rep.v11TpmCapHash.empty()) ? 1.0f : 0.0f;

    // Group 2 [12..17]: ACPI & Firmware Integrity
    f[12] = rep.acpiCrossConflict ? 1.0f : 0.0f;
    f[13] = rep.v11ContraAcpiSmbiosMut ? 1.0f : 0.0f;
    f[14] = rep.v11AcpiHasTpm2Table ? 1.0f : 0.0f;
    f[15] = cl01(static_cast<double>(rep.acpiDirTableCount) / 32.0);
    f[16] = cl01(static_cast<double>(rep.v11AcpiSsdtCount) / 24.0);
    f[17] = rep.uefiBootAnomaly ? 1.0f : 0.0f;

    // Group 3 [18..23]: Storage Controller & Serial Grammar
    f[18] = rep.storageCrossMismatch ? 1.0f : 0.0f;
    f[19] = rep.mountedDevicesMismatch ? 1.0f : 0.0f;
    f[20] = rep.ntObjVsWmiDiskSplit ? 1.0f : 0.0f;
    f[21] = rep.v11ContraStorageGeomLock ? 1.0f : 0.0f;
    f[22] = (rep.v12StorageGrammarViolations > 0) ? 1.0f : 0.0f;
    f[23] = cl01(static_cast<double>(rep.v11FixedDriveCount) / 6.0);

    // Group 4 [24..29]: Network, MAC OUI & Dhcpv6DUID
    f[24] = rep.nicMacSpoofed ? 1.0f : 0.0f;
    f[25] = rep.nicLaaPermSpoofed ? 1.0f : 0.0f;
    f[26] = rep.ndisMacVsLuidDhcpSplit ? 1.0f : 0.0f;
    f[27] = rep.v11ContraDhcpv6MacSpoof ? 1.0f : 0.0f;
    f[28] = rep.v12NicOuiMismatch ? 1.0f : 0.0f;
    f[29] = rep.vpnSplitRouteDetected ? 0.5f : 0.0f; // Benign VPN context marker

    // Group 5 [30..35]: Ring-3 API Integrity & Memory Shield
    f[30] = (rep.v12ApisInlineHooked > 0) ? 1.0f : 0.0f;
    f[31] = ntSplit ? 1.0f : 0.0f;
    f[32] = (rep.pebUnlinkedModules > 0 || rep.erasedPeHeaders > 0) ? 1.0f : 0.0f;
    f[33] = (rep.moduleStompTampered > 0) ? 1.0f : 0.0f;
    f[34] = (rep.sleepObfSuspects > 0) ? 1.0f : 0.0f;
    f[35] = (rep.memTripwirePagesTripped > 0) ? 1.0f : 0.0f;

    // Group 6 [36..41]: Bare-Metal GPU & CPU Silicon Physics (Stratum 0)
    f[36] = rep.v11GpuComputeActive ? 1.0f : 0.0f;
    f[37] = cl01(rep.v11GpuAluBankRatio / 3.0);
    f[38] = cl01(rep.v11GpuStrideRatio / 5.0);
    f[39] = cl01(rep.v11CoreFarPingNs / 120.0);
    f[40] = cl01(rep.dramRowMissNs / 120.0);
    f[41] = cl01(rep.nvme4kP50Us / 1000.0);

    // Group 7 [42..47]: 4-Crystal PUF & Bus Coherency
    f[42] = rep.audioDspMeasured ? 1.0f : 0.0f;
    f[43] = cl01(std::fabs(rep.vblankQpcPpm) / 2000.0);
    f[44] = cl01(std::fabs(rep.gpuQpcPpmDrift) / 5000.0);
    f[45] = cl01(std::fabs(rep.audioDspQpcPpm) / 2000.0);
    f[46] = cl01((rep.dmaBusJitterRatio - 1.0) / 3.0);
    f[47] = rep.dmaBusSnoopSuspected ? 1.0f : 0.0f;

    // Group 8 [48..53]: PCIe Bus Topology & Device-Birth Genealogy
    f[48] = cl01(static_cast<double>(rep.v11PcieSubsysCount) / 64.0);
    f[49] = cl01(static_cast<double>(rep.v11UsbContainerCount) / 16.0);
    f[50] = cl01(static_cast<double>(rep.v11DeviceBirthSkewDays) / 365.0);
    f[51] = rep.v11ContraDeviceBirthSkew ? 1.0f : 0.0f;
    f[52] = cl01(static_cast<double>(rep.audioJackCount) / 10.0);
    f[53] = cl01(static_cast<double>(rep.hidFleetCount) / 24.0);

    // Group 9 [54..59]: OS Archaeology & Chronology Consistency (Stratum 3)
    f[54] = cl01(static_cast<double>(rep.osBirthAnchorsCollected) / 5.0);
    f[55] = rep.osPartialCleanerDetected ? 1.0f : 0.0f;
    f[56] = rep.v11ContraOs7WayChrono ? 1.0f : 0.0f;
    f[57] = rep.cleanerWipeSuspected ? 1.0f : 0.0f;
    f[58] = cl01(static_cast<double>(rep.v11DriverStorePkgCount) / 1000.0);
    f[59] = cl01(static_cast<double>(rep.v11CbsPkgCount) / 6000.0);

    // Group 10 [60..65]: Execution Paleontology & Registry Fossils
    f[60] = cl01(static_cast<double>(rep.loaderPaleoScore) / 100.0);
    f[61] = rep.paleoHistoryWiped ? 1.0f : 0.0f;
    f[62] = rep.setupApiWiped ? 1.0f : 0.0f;
    f[63] = rep.winsatHardwareConflict ? 1.0f : 0.0f;
    f[64] = rep.winsatCleanerWipe ? 1.0f : 0.0f;
    f[65] = hiveAnom ? 1.0f : 0.0f;

    // Group 11 [66..71]: Kernel Drivers & Boot Security Posture
    f[66] = (rep.kernelSpoofTraceCount > 0) ? 1.0f : 0.0f;
    f[67] = (legacyDrvCount > 0) ? 1.0f : 0.0f;
    f[68] = rep.bootTestSigningOn ? 1.0f : 0.0f;
    f[69] = rep.bootNoIntegrity ? 1.0f : 0.0f;
    f[70] = (rep.ntDeviceSuspCount > 0) ? 1.0f : 0.0f;
    f[71] = att.secureBootOn ? 1.0f : 0.0f;

    // Group 12 [72..77]: Guest VM, Hypervisor & Cloud PC
    f[72] = rep.isGuestVm ? 1.0f : 0.0f;
    f[73] = rep.isHostVbsRootPartition ? 1.0f : 0.0f; // Explicit Win11 VBS Zero-FP anchor!
    f[74] = cl01(static_cast<double>(att.hv.hvRiskScore) / 100.0);
    f[75] = cl01((att.hv.crossCoreTscSpoofRatio - 1.0) / 5.0);
    f[76] = rep.isCloudOrRemotePc ? 1.0f : 0.0f;
    f[77] = rep.gpuSoftwareEmulated ? 1.0f : 0.0f;

    // Group 13 [78..83]: DMA / FPGA & Display Forensics
    f[78] = cl01(static_cast<double>(rep.dmaRiskScore) / 100.0);
    f[79] = (rep.yellowBangPcieCount > 0) ? 1.0f : 0.0f;
    f[80] = rep.edidVsGfxConfigSplit ? 1.0f : 0.0f;
    f[81] = rep.v11ContraDisplayColorClone ? 1.0f : 0.0f;
    f[82] = rep.spoofWithoutReinstallSplit ? 1.0f : 0.0f;
    f[83] = rep.ctrlSysInfoSplit ? 1.0f : 0.0f;

    // Group 14 [84..89]: Input & Hardware Coupling
    f[84] = rep.hidDualInjectionSuspected ? 1.0f : 0.0f;
    f[85] = cl01(rep.tremor8To12HzRatio);
    f[86] = cl01(rep.humanMotorMaturity);
    f[87] = rep.selfDrxBpDetected ? 1.0f : 0.0f;
    f[88] = rep.selfInstrCallback ? 1.0f : 0.0f;
    f[89] = (rep.qpcFreqHz > 0 && (rep.timerJitterRatio < 0.78 || rep.timerJitterRatio > 1.28)) ? 1.0f : 0.0f;

    // Group 15 [90..95]: Aggregate Cross-Layer Contradiction Summary & Context
    f[90] = cl01(static_cast<double>(rep.contradictionCount) / 3.0);
    f[91] = cl01(static_cast<double>(rep.v11ContradictionCount) / 3.0);
    f[92] = cl01(static_cast<double>(rep.v12ContradictionCount) / 3.0);
    f[93] = cl01(static_cast<double>(rep.v11NetGraveyardCount) / 250.0);
    f[94] = cl01(static_cast<double>(rep.mmDevicesHistCount) / 80.0);
    f[95] = cl01(rep.cpuInstrMixRatio / 16.0);

    return f;
}

} // namespace kry
