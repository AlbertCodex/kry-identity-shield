#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "apex_predator_v7.hpp"

#include <Windows.h>
#include <SetupAPI.h>
#include <cfgmgr32.h>
#include <TlHelp32.h>

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <map>
#include <sstream>
#include <string>
#include <vector>

namespace kry {

namespace {

std::string ToLowerStr(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string ToUpperStr(std::string s) {
    for (char& c : s) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    return s;
}

bool HasSubCI(const std::string& hay, const char* needle) {
    if (hay.empty() || !needle || !needle[0]) return false;
    return ToLowerStr(hay).find(ToLowerStr(needle)) != std::string::npos;
}

std::string BaseNameLower(const std::string& path) {
    auto pos = path.find_last_of("\\/");
    std::string bn = (pos == std::string::npos) ? path : path.substr(pos + 1);
    return ToLowerStr(bn);
}

std::string Rot13Decode(const std::string& s) {
    std::string out = s;
    for (char& c : out) {
        if (c >= 'a' && c <= 'z') c = static_cast<char>('a' + (c - 'a' + 13) % 26);
        else if (c >= 'A' && c <= 'Z') c = static_cast<char>('A' + (c - 'A' + 13) % 26);
    }
    return out;
}

std::string JoinTags(const std::vector<std::string>& v) {
    if (v.empty()) return "NONE";
    std::ostringstream oss;
    for (size_t i = 0; i < v.size(); ++i) {
        if (i) oss << "+";
        oss << v[i];
    }
    return oss.str();
}

// =========================================================================
// 1. Pure Ring-3 Anti-DMA / PCIe FPGA & Cloned-Firmware Detector
// =========================================================================
void RunRing3AntiDmaAudit(AntiSpooferReport& rep,
                          const AttestationStatus& att,
                          const std::vector<DeviceNode>& devices) {
    int risk = 0;
    int yellowBangPcie = 0;
    int usbSerialBridges = 0;
    bool ft601Found = false;
    std::vector<std::string> ev;
    auto pushEv = [&](const std::string& tag) {
        if (std::find(ev.begin(), ev.end(), tag) == ev.end()) ev.push_back(tag);
    };

    // Pass A: Direct SetupDi + CM_Get_DevNode_Status scan across ALL present PCI & USB devices
    HDEVINFO hDev = SetupDiGetClassDevsA(nullptr, nullptr, nullptr, DIGCF_ALLCLASSES | DIGCF_PRESENT);
    std::map<std::string, int> nicVidPidWorking;
    std::map<std::string, int> nicVidPidBroken;

    if (hDev != INVALID_HANDLE_VALUE) {
        SP_DEVINFO_DATA did{};
        did.cbSize = sizeof(did);
        for (DWORD idx = 0; SetupDiEnumDeviceInfo(hDev, idx, &did); ++idx) {
            char instId[512]{};
            if (!SetupDiGetDeviceInstanceIdA(hDev, &did, instId, sizeof(instId), nullptr)) continue;
            std::string instUp = ToUpperStr(instId);

            char descBuf[256]{};
            SetupDiGetDeviceRegistryPropertyA(hDev, &did, SPDRP_DEVICEDESC, nullptr,
                                              reinterpret_cast<PBYTE>(descBuf), sizeof(descBuf) - 1, nullptr);
            std::string desc(descBuf);

            ULONG status = 0, prob = 0;
            bool hasProblem = false;
            if (CM_Get_DevNode_Status(&status, &prob, did.DevInst, 0) == CR_SUCCESS) {
                hasProblem = ((status & DN_HAS_PROBLEM) != 0) &&
                             (prob == CM_PROB_FAILED_START || prob == CM_PROB_FAILED_INSTALL ||
                              prob == CM_PROB_NEED_RESTART || prob == CM_PROB_DISABLED ||
                              prob == CM_PROB_FAILED_POST_START || prob == 28 || prob == 43);
            }

            if (instUp.rfind("PCI\\", 0) == 0) {
                // Known FPGA / PCIe DMA Screamer silicon vendors
                if (instUp.find("VEN_10EE") != std::string::npos) {
                    risk += 85; pushEv("FPGA_PCIE:XILINX_VEN_10EE");
                } else if (instUp.find("VEN_1172") != std::string::npos) {
                    risk += 85; pushEv("FPGA_PCIE:ALTERA_INTEL_VEN_1172");
                } else if (instUp.find("VEN_1204") != std::string::npos) {
                    risk += 80; pushEv("FPGA_PCIE:LATTICE_VEN_1204");
                } else if (instUp.find("VEN_11AA") != std::string::npos) {
                    risk += 80; pushEv("FPGA_PCIE:ACTEL_VEN_11AA");
                }

                // Track Yellow-Bang / No-Driver PCIe devices (classic symptom of flashed cloned-firmware DMA cards!)
                if (hasProblem) {
                    yellowBangPcie++;
                    auto vPos = instUp.find("VEN_");
                    auto dPos = instUp.find("DEV_");
                    if (vPos != std::string::npos && dPos != std::string::npos && vPos + 8 <= instUp.size() && dPos + 8 <= instUp.size()) {
                        std::string vp = instUp.substr(vPos, 8) + "_" + instUp.substr(dPos, 8);
                        nicVidPidBroken[vp]++;
                    }
                    // Unbound PCI RAM / Unknown controller with problem code
                    if (HasSubCI(desc, "ram controller") || HasSubCI(desc, "memory controller") ||
                        HasSubCI(desc, "network") || HasSubCI(desc, "ethernet") || HasSubCI(desc, "wi-fi") ||
                        desc.empty()) {
                        pushEv("PCIE_YELLOWBANG:" + (desc.empty() ? "UNKNOWN" : desc.substr(0, 24)));
                    }
                } else {
                    auto vPos = instUp.find("VEN_");
                    auto dPos = instUp.find("DEV_");
                    if (vPos != std::string::npos && dPos != std::string::npos && vPos + 8 <= instUp.size() && dPos + 8 <= instUp.size()) {
                        std::string vp = instUp.substr(vPos, 8) + "_" + instUp.substr(dPos, 8);
                        nicVidPidWorking[vp]++;
                    }
                }
            } else if (instUp.rfind("USB\\", 0) == 0) {
                // FTDI FT601 / FT600 SuperSpeed USB 3.0 FIFO bridge (used on 95% of 2nd-PC DMA FPGA cards!)
                if (instUp.find("VID_0403&PID_601F") != std::string::npos ||
                    instUp.find("VID_0403&PID_601E") != std::string::npos ||
                    instUp.find("VID_0403&PID_6010") != std::string::npos) {
                    ft601Found = true;
                    usbSerialBridges++;
                    risk += 60;
                    pushEv("USB3_DMA_FIFO:FTDI_FT601");
                } else if (instUp.find("VID_1A86") != std::string::npos || // CH340 / KMBox / Makcu
                           instUp.find("VID_10C4") != std::string::npos || // CP210x
                           instUp.find("VID_2341") != std::string::npos || // Arduino
                           instUp.find("VID_16C0") != std::string::npos) { // Teensy
                    usbSerialBridges++;
                }
            }
        }
        SetupDiDestroyDeviceInfoList(hDev);
    }

    // Also scan DeviceNode graph for any FPGA vendors if SetupDi missed anything
    for (const auto& d : devices) {
        std::string hw = ToUpperStr(d.hardwareId);
        if (hw.find("VEN_10EE") != std::string::npos) { risk = (std::max)(risk, 85); pushEv("FPGA_PCIE:XILINX_VEN_10EE"); }
        if (hw.find("VEN_1172") != std::string::npos) { risk = (std::max)(risk, 85); pushEv("FPGA_PCIE:ALTERA_INTEL_VEN_1172"); }
    }

    // Cloned-Firmware Ghost NIC/PCIe Correlation (Zero-FP: ignores single harmless USB Arduino!)
    for (const auto& [vp, brokenCnt] : nicVidPidBroken) {
        if (brokenCnt > 0 && nicVidPidWorking[vp] > 0) {
            risk += 45;
            pushEv("CLONED_PCIE_DUPLICATE_GHOST:" + vp);
        }
    }
    if (ft601Found && yellowBangPcie > 0) {
        risk += 35;
        pushEv("CORRELATED_FT601_PLUS_YELLOWBANG_PCIE");
    } else if (yellowBangPcie > 0 && usbSerialBridges > 0 && !att.iommuDmaProt) {
        risk += 30;
        pushEv("YELLOWBANG_PCIE_PLUS_USB_BRIDGE_NO_IOMMU");
    }

    rep.yellowBangPcieCount = yellowBangPcie;
    rep.usbSerialBridgeCount = usbSerialBridges;
    rep.dmaRiskScore = (std::min)(100, risk);
    rep.dmaHardwareSuspected = (rep.dmaRiskScore >= 75);
    rep.dmaEvidence = JoinTags(ev);
}

// =========================================================================
// 2. Pure Ring-3 Anti-Cloud-PC / Remote-Play / Headless Farm Detector
// =========================================================================
void RunRing3AntiCloudPcAudit(AntiSpooferReport& rep, const AttestationStatus& att) {
    int conf = 0;
    std::string cType = "LOCAL_CONSOLE";
    std::vector<std::string> ev;
    auto pushHit = [&](int pts, const char* typeName, const std::string& tag) {
        conf += pts;
        if (cType == "LOCAL_CONSOLE" && typeName && typeName[0]) cType = typeName;
        if (std::find(ev.begin(), ev.end(), tag) == ev.end()) ev.push_back(tag);
    };

    // 1) Windows Terminal Services / Active RDP Session
    if (GetSystemMetrics(SM_REMOTESESSION) != 0) {
        pushHit(95, "RDP_REMOTE", "WIN32:SM_REMOTESESSION_ACTIVE");
    }
    HMODULE hWts = LoadLibraryW(L"wtsapi32.dll");
    if (hWts) {
        using PFN_WtsQuery = BOOL(WINAPI*)(HANDLE, DWORD, DWORD, LPWSTR*, DWORD*);
        using PFN_WtsFree  = VOID(WINAPI*)(PVOID);
        auto pQuery = reinterpret_cast<PFN_WtsQuery>(GetProcAddress(hWts, "WTSQuerySessionInformationW"));
        auto pFree  = reinterpret_cast<PFN_WtsFree>(GetProcAddress(hWts, "WTSFreeMemory"));
        if (pQuery && pFree) {
            LPWSTR pBuf = nullptr;
            DWORD bytes = 0;
            // WTS_CURRENT_SERVER_HANDLE=0, WTS_CURRENT_SESSION=(DWORD)-1, WTSClientProtocolType=16
            if (pQuery(nullptr, static_cast<DWORD>(-1), 16, &pBuf, &bytes) && pBuf && bytes >= 2) {
                USHORT proto = *reinterpret_cast<USHORT*>(pBuf);
                if (proto == 2) pushHit(95, "RDP_REMOTE", "WTS:PROTOCOL_RDP");
                else if (proto == 1) pushHit(95, "CLOUD_VGPU", "WTS:PROTOCOL_ICA_CITRIX");
            }
            if (pBuf) pFree(pBuf);
        }
        FreeLibrary(hWts);
    }

    // 2) Cloud Datacenter / Virtualized vGPU Adapters (Tesla / GRID / L4 / A10G / T4 / Shadow / Parsec VDD)
    const std::string& gpu = rep.gpuDxgiName;
    if (HasSubCI(gpu, "nvidia grid") || HasSubCI(gpu, "tesla") || HasSubCI(gpu, "l40s") ||
        HasSubCI(gpu, "a10g") || HasSubCI(gpu, "quadro virtual") || HasSubCI(gpu, "vgpu") ||
        HasSubCI(gpu, "shadow") || HasSubCI(gpu, "dcv display")) {
        pushHit(90, "CLOUD_VGPU", "GPU_CLOUD:" + gpu.substr(0, 28));
    }

    // Check active display devices for Virtual Display Drivers (Parsec VDD, Shadow, NICE DCV, Citrix)
    int physDisplayAdapters = 0;
    bool virtualDisplayDriverActive = false;
    DISPLAY_DEVICEA dd{};
    dd.cb = sizeof(dd);
    for (DWORD i = 0; EnumDisplayDevicesA(nullptr, i, &dd, 0); ++i) {
        if ((dd.StateFlags & DISPLAY_DEVICE_ACTIVE) == 0) continue;
        std::string ds(dd.DeviceString);
        if (HasSubCI(ds, "parsec virtual") || HasSubCI(ds, "shadow") || HasSubCI(ds, "nice dcv") ||
            HasSubCI(ds, "citrix indirect") || HasSubCI(ds, "teradici") || HasSubCI(ds, "iddsampledriver")) {
            virtualDisplayDriverActive = true;
            pushHit(75, "SHADOW_PC", "VDD_ACTIVE:" + ds.substr(0, 24));
        } else {
            physDisplayAdapters++;
        }
    }

    // 3) Cloud / Remote Streaming Daemons Running LIVE + Headless Signal Correlation
    // Zero-FP: Having Parsec or AnyDesk running on a local PC with a real physical monitor & audio jacks NEVER blocks!
    bool streamDaemonLive = false;
    std::string liveStreamProc;
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(hSnap, &pe)) {
            do {
                std::string pn;
                for (wchar_t* p = pe.szExeFile; *p; ++p) pn.push_back(static_cast<char>(std::tolower(*p & 0xFF)));
                if (pn == "shadow.exe" || pn == "shadowrenderer.exe" || pn == "blade.exe") {
                    pushHit(85, "SHADOW_PC", "PROC:" + pn);
                } else if (pn == "dcvserver.exe" || pn == "pcoip_server_win32.exe") {
                    pushHit(90, "CLOUD_VGPU", "PROC:" + pn);
                } else if (pn == "parsecd.exe" || pn == "sunshine.exe" || pn == "rustdesk.exe" || pn == "anydesk.exe") {
                    streamDaemonLive = true;
                    liveStreamProc = pn;
                }
            } while (Process32NextW(hSnap, &pe));
        }
        CloseHandle(hSnap);
    }

    bool headlessHardware = (rep.edidAnchors.empty() && rep.audioJackCount == 0);
    if (streamDaemonLive && (headlessHardware || virtualDisplayDriverActive)) {
        pushHit(80, "HEADLESS_STREAM_FARM", "HEADLESS_STREAM:" + liveStreamProc);
    }

    // Cloud SMBIOS hints (Shadow / Paperspace / Boosteroid / AWS / Azure)
    std::string fw = att.fw.sysVendor + " " + att.fw.sysProduct + " " + att.fw.boardVendor;
    if (HasSubCI(fw, "blade") && HasSubCI(fw, "shadow")) {
        pushHit(90, "SHADOW_PC", "SMBIOS:Blade_Shadow");
    }

    (void)physDisplayAdapters;
    rep.cloudPcConfidence = (std::min)(100, conf);
    rep.isCloudOrRemotePc = (rep.cloudPcConfidence >= 75);
    rep.cloudPcType = rep.isCloudOrRemotePc ? cType : "LOCAL_CONSOLE";
    rep.cloudPcEvidence = JoinTags(ev);
}

// =========================================================================
// 3. Pure Ring-3 Spoofer-Loader Runtime Paleontology (Un-Cleanable Exec Ghosts)
// =========================================================================
bool IsUnambiguousSpooferOrMapperExe(const std::string& baseLower) {
    // Strictly match basename only (never parent directories!) -> Zero-FP on dev workspaces!
    static const char* kExactTools[] = {
        "kdmapper.exe", "kdu.exe", "drvmap.exe", "iqvw64e.sys",
        "amidewin.exe", "amidewinx64.exe", "afuwinx64.exe", "afuwin.exe",
        "dsefix.exe", "gdrvloader.exe", "volumeid.exe", "volumeid64.exe",
        "tmac.exe", "macshift.exe", "hwidchanger.exe", "hwspoofer.exe",
        "smbioschanger.exe", "efimapper.exe", "spoofer_loader.exe", "perm_spoofer.exe"
    };
    for (const char* t : kExactTools) {
        if (baseLower == t) return true;
    }
    if (baseLower.find("kdmapper") != std::string::npos ||
        baseLower.find("amidewin") != std::string::npos ||
        baseLower.find("smbioschanger") != std::string::npos ||
        baseLower.find("hwspoofer") != std::string::npos) {
        return true;
    }
    return false;
}

void ScanRegistryValueNamesForGhosts(HKEY root,
                                     const char* subKey,
                                     const char* sourceTag,
                                     bool rot13,
                                     int& outKeyReadable,
                                     int& outEntryCount,
                                     int& score,
                                     std::vector<std::string>& ev) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExA(root, subKey, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS) {
        return;
    }
    outKeyReadable++;

    char valName[1024]{};
    for (DWORD i = 0; i < 4096; ++i) {
        DWORD vLen = sizeof(valName) - 1;
        DWORD type = 0;
        LONG rc = RegEnumValueA(hKey, i, valName, &vLen, nullptr, &type, nullptr, nullptr);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) continue;
        outEntryCount++;

        std::string raw(valName, vLen);
        if (rot13) raw = Rot13Decode(raw);
        // MuiCache appends ".FriendlyAppName" or ".ApplicationCompany"
        auto dotFriendly = raw.find(".FriendlyAppName");
        if (dotFriendly != std::string::npos) raw = raw.substr(0, dotFriendly);
        auto dotComp = raw.find(".ApplicationCompany");
        if (dotComp != std::string::npos) raw = raw.substr(0, dotComp);

        std::string bn = BaseNameLower(raw);
        if (IsUnambiguousSpooferOrMapperExe(bn)) {
            bool deletedFromDisk = (raw.size() > 3 && raw[1] == ':' && GetFileAttributesA(raw.c_str()) == INVALID_FILE_ATTRIBUTES);
            score += deletedFromDisk ? 75 : 65;
            std::string tag = std::string(sourceTag) + ":" + bn + (deletedFromDisk ? "(DELETED_GHOST)" : "(ON_DISK)");
            if (std::find(ev.begin(), ev.end(), tag) == ev.end()) ev.push_back(tag);
        }
    }
    RegCloseKey(hKey);
}

void RunLoaderPaleontologyAudit(AntiSpooferReport& rep) {
    int score = 0;
    int readableStores = 0;
    int muiCnt = 0, compatCnt = 0, uaCnt = 0;
    std::vector<std::string> ev;

    ScanRegistryValueNamesForGhosts(
        HKEY_CURRENT_USER,
        "Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache",
        "MUICACHE", false, readableStores, muiCnt, score, ev);

    ScanRegistryValueNamesForGhosts(
        HKEY_CURRENT_USER,
        "Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store",
        "APPCOMPAT_STORE", false, readableStores, compatCnt, score, ev);

    ScanRegistryValueNamesForGhosts(
        HKEY_CURRENT_USER,
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\\Count",
        "USERASSIST_ROT13", true, readableStores, uaCnt, score, ev);

    int totalEntries = muiCnt + compatCnt + uaCnt;
    rep.paleoTotalEntries = totalEntries;

    // Anti-Forensic Wipe Contradiction:
    // On any real Windows installation used for > 1 day, MuiCache + CompatStore + UserAssist have dozens/hundreds of entries.
    // All 3 simultaneously empty while readable -> forensic cleaner wiped execution history!
    bool wiped = (readableStores >= 2 && totalEntries == 0);
    rep.paleoHistoryWiped = wiped;
    if (wiped) {
        score += 70;
        ev.push_back("PALEO_EXEC_HISTORY_WIPED(Mui=0,Compat=0,UserAssist=0)");
    }

    rep.loaderPaleoScore = (std::min)(100, score);
    rep.loaderPaleoEvidence = JoinTags(ev);
}

} // namespace

void CollectApexPredatorV7Telemetry(AntiSpooferReport& rep,
                                    const AttestationStatus& att,
                                    const std::vector<DeviceNode>& devices) {
    RunRing3AntiDmaAudit(rep, att, devices);
    RunRing3AntiCloudPcAudit(rep, att);
    RunLoaderPaleontologyAudit(rep);
}

} // namespace kry
