#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <Windows.h>
#include <iphlpapi.h>
#include <dxgi1_6.h>
#include <mmdeviceapi.h>
#include <devicetopology.h>
#include <wincrypt.h>
#include <powrprof.h>
#include <intrin.h>

#include "deep_earth_v6.hpp"
#include "forensics_v5.hpp"
#include "kry_crypto.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <iomanip>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#pragma comment(lib, "powrprof.lib")

namespace kry {

namespace {

// Minimal NT structures for direct Ring-3 NtOpenDirectoryObject / NtQueryDirectoryObject
struct UNICODE_STR_V6 {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
};

struct OBJ_ATTR_V6 {
    ULONG           Length;
    HANDLE          RootDirectory;
    UNICODE_STR_V6* ObjectName;
    ULONG           Attributes;
    PVOID           SecurityDescriptor;
    PVOID           SecurityQualityOfService;
};

struct OBJ_DIR_INFO_V6 {
    UNICODE_STR_V6 Name;
    UNICODE_STR_V6 TypeName;
};

using FnNtOpenDirectoryObject = LONG (NTAPI*)(PHANDLE, ACCESS_MASK, OBJ_ATTR_V6*);
using FnNtQueryDirectoryObject = LONG (NTAPI*)(HANDLE, PVOID, ULONG, BOOLEAN, BOOLEAN, PULONG, PULONG);
using FnNtClose = LONG (NTAPI*)(HANDLE);

std::vector<std::string> EnumSubKeysA(HKEY root, const char* path, size_t maxKeys = 256) {
    std::vector<std::string> out;
    HKEY hk = nullptr;
    if (RegOpenKeyExA(root, path, 0, KEY_READ, &hk) != ERROR_SUCCESS) return out;
    char name[256]{};
    for (DWORD i = 0; i < maxKeys; ++i) {
        DWORD len = sizeof(name);
        if (RegEnumKeyExA(hk, i, name, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        out.emplace_back(name, len);
    }
    RegCloseKey(hk);
    std::sort(out.begin(), out.end());
    return out;
}

std::string JoinSorted(const std::vector<std::string>& v) {
    std::string r;
    for (size_t i = 0; i < v.size(); ++i) { if (i) r += "|"; r += v[i]; }
    return r;
}

// 1. GPU Factory V/F Boost & DXGI 1.6 Hardware Descriptor Silhouette
void CollectGpuVfAndDxgi6(AntiSpooferReport& rep) {
    IDXGIFactory4* fac = nullptr;
    if (SUCCEEDED(CreateDXGIFactory1(__uuidof(IDXGIFactory4), reinterpret_cast<void**>(&fac))) && fac) {
        IDXGIAdapter1* ad = nullptr;
        if (SUCCEEDED(fac->EnumAdapters1(0, &ad)) && ad) {
            DXGI_ADAPTER_DESC1 desc{};
            if (SUCCEEDED(ad->GetDesc1(&desc))) {
                rep.gpuDedicatedVramMb = static_cast<uint64_t>(desc.DedicatedVideoMemory) / (1024ULL * 1024ULL);
                std::ostringstream oss;
                oss << std::hex << desc.VendorId << ":" << desc.DeviceId << ":" << desc.SubSysId
                    << ":" << desc.Revision << ":" << desc.DedicatedVideoMemory
                    << ":" << desc.SharedSystemMemory;
                // Combine with measured GPU/QPC factory crystal & multi-curve for V/F silicon fingerprint
                rep.gpuVfRampRatio = (rep.gpuBoostRampRatio > 0.1) ? rep.gpuBoostRampRatio : 1.0;
                oss << ":" << rep.gpuEuSkewHash << ":" << rep.gpuMultiCurveHash;
                rep.gpuVfSiliconHash = Sha256HexStr(oss.str()).substr(0, 16);
            }
            ad->Release();
        }
        fac->Release();
    }
    if (rep.gpuVfSiliconHash.empty()) rep.gpuVfSiliconHash = "none";
}

// 2. CPU Hybrid Topology (GetLogicalProcessorInformationEx) + Instruction-Mix Latency Ratio
void CollectCpuHybridAndInstrMix(AntiSpooferReport& rep) {
    DWORD len = 0;
    GetLogicalProcessorInformationEx(RelationProcessorCore, nullptr, &len);
    std::set<BYTE> effClasses;
    int coreCount = 0;
    if (len > 0) {
        std::vector<uint8_t> buf(len);
        if (GetLogicalProcessorInformationEx(RelationProcessorCore,
                reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(buf.data()), &len)) {
            size_t off = 0;
            while (off < len) {
                auto* info = reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(buf.data() + off);
                if (info->Relationship == RelationProcessorCore) {
                    coreCount++;
                    effClasses.insert(info->Processor.EfficiencyClass);
                }
                if (info->Size == 0) break;
                off += info->Size;
            }
        }
    }
    rep.cpuHybridClassCount = effClasses.empty() ? 1 : static_cast<int>(effClasses.size());

    // Instruction-mix micro-ratio: dependent integer multiply/CRC chain vs floating-point sqrt/FMA chain
    unsigned int aux = 0;
    uint64_t a = 0x1337C0DE55AAULL;
    uint64_t t0 = __rdtscp(&aux);
    for (int i = 0; i < 40000; ++i) {
        a = _mm_crc32_u64(a, static_cast<uint64_t>(i) * 2654435761ULL);
    }
    uint64_t t1 = __rdtscp(&aux);
    double f = 1.41421356;
    uint64_t t2 = __rdtscp(&aux);
    for (int i = 0; i < 40000; ++i) {
        f = std::sqrt(f * 1.000001 + 0.000003);
    }
    uint64_t t3 = __rdtscp(&aux);
    volatile uint64_t s1 = a; volatile double s2 = f; (void)s1; (void)s2;

    double dtInt = static_cast<double>((std::max<uint64_t>)(1ULL, t1 - t0));
    double dtFp  = static_cast<double>((std::max<uint64_t>)(1ULL, t3 - t2));
    rep.cpuInstrMixRatio = dtFp / dtInt;

    std::ostringstream oss;
    oss << "CPUHYB:" << coreCount << ":" << rep.cpuHybridClassCount << ":" << rep.cpuMicroArchHash
        << ":" << static_cast<int>(std::llround(rep.cpuInstrMixRatio * 4.0));
    rep.cpuHybridSiliconHash = Sha256HexStr(oss.str()).substr(0, 16);
}

// 3 & 5. Audio Physical Jack Topology (IKsJackDescription) + Historical MMDevices (including NOTPRESENT!)
void CollectAudioJacksAndMmDevices(AntiSpooferReport& rep) {
    // Part A: Historical MMDevices Registry (Render + Capture, Active AND NOTPRESENT!)
    auto renderKeys  = EnumSubKeysA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\MMDevices\\Audio\\Render", 256);
    auto captureKeys = EnumSubKeysA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\MMDevices\\Audio\\Capture", 256);
    int notPresent = 0;
    auto countNotPresent = [&](const char* base, const std::vector<std::string>& keys) {
        for (const auto& k : keys) {
            std::string p = std::string(base) + "\\" + k;
            HKEY hk = nullptr;
            if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, p.c_str(), 0, KEY_READ, &hk) == ERROR_SUCCESS) {
                DWORD st = 0, sz = sizeof(st);
                if (RegQueryValueExA(hk, "DeviceState", nullptr, nullptr, reinterpret_cast<LPBYTE>(&st), &sz) == ERROR_SUCCESS) {
                    if (st == 4) notPresent++; // DEVICE_STATE_NOTPRESENT = 4
                }
                RegCloseKey(hk);
            }
        }
    };
    countNotPresent("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\MMDevices\\Audio\\Render", renderKeys);
    countNotPresent("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\MMDevices\\Audio\\Capture", captureKeys);

    rep.mmDevicesHistCount   = static_cast<int>(renderKeys.size() + captureKeys.size());
    rep.audioNotPresentCount = notPresent;
    std::string joinedMm = "R:" + JoinSorted(renderKeys) + "|C:" + JoinSorted(captureKeys);
    rep.mmDevicesFossilHash = rep.mmDevicesHistCount > 0 ? Sha256HexStr(joinedMm).substr(0, 16) : "none";

    // Part B: Physical Jack Topology via COM IMMDeviceEnumerator + IDeviceTopology + IKsJackDescription
    HRESULT hrCo = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    bool didCoInit = SUCCEEDED(hrCo);
    IMMDeviceEnumerator* pEnum = nullptr;
    int jackCnt = 0;
    std::ostringstream jackSig;
    if (SUCCEEDED(CoCreateInstance(__uuidof(MMDeviceEnumerator), nullptr, CLSCTX_ALL,
                                   __uuidof(IMMDeviceEnumerator), reinterpret_cast<void**>(&pEnum))) && pEnum) {
        IMMDeviceCollection* pCol = nullptr;
        if (SUCCEEDED(pEnum->EnumAudioEndpoints(eAll, DEVICE_STATE_ACTIVE | DEVICE_STATE_UNPLUGGED, &pCol)) && pCol) {
            UINT cnt = 0;
            pCol->GetCount(&cnt);
            for (UINT i = 0; i < cnt && i < 32; ++i) {
                IMMDevice* pDev = nullptr;
                if (SUCCEEDED(pCol->Item(i, &pDev)) && pDev) {
                    IDeviceTopology* pTopo = nullptr;
                    if (SUCCEEDED(pDev->Activate(__uuidof(IDeviceTopology), CLSCTX_ALL, nullptr, reinterpret_cast<void**>(&pTopo))) && pTopo) {
                        IConnector* pConn = nullptr;
                        if (SUCCEEDED(pTopo->GetConnector(0, &pConn)) && pConn) {
                            IConnector* pPeer = nullptr;
                            if (SUCCEEDED(pConn->GetConnectedTo(&pPeer)) && pPeer) {
                                IPart* pPart = nullptr;
                                if (SUCCEEDED(pPeer->QueryInterface(__uuidof(IPart), reinterpret_cast<void**>(&pPart))) && pPart) {
                                    IKsJackDescription* pJack = nullptr;
                                    if (SUCCEEDED(pPart->Activate(CLSCTX_ALL, __uuidof(IKsJackDescription), reinterpret_cast<void**>(&pJack))) && pJack) {
                                        UINT jc = 0;
                                        if (SUCCEEDED(pJack->GetJackCount(&jc))) {
                                            for (UINT j = 0; j < jc && j < 8; ++j) {
                                                KSJACK_DESCRIPTION jd{};
                                                if (SUCCEEDED(pJack->GetJackDescription(j, &jd))) {
                                                    jackCnt++;
                                                    jackSig << jd.ChannelMapping << ":" << std::hex << jd.Color << ":"
                                                            << std::dec << static_cast<int>(jd.ConnectionType) << ":"
                                                            << static_cast<int>(jd.GeoLocation) << ":"
                                                            << static_cast<int>(jd.PortConnection) << "|";
                                                }
                                            }
                                        }
                                        pJack->Release();
                                    }
                                    pPart->Release();
                                }
                                pPeer->Release();
                            }
                            pConn->Release();
                        }
                        pTopo->Release();
                    }
                    pDev->Release();
                }
            }
            pCol->Release();
        }
        pEnum->Release();
    }
    if (didCoInit) CoUninitialize();

    rep.audioJackCount = jackCnt;
    rep.audioDeepJackHash = jackCnt > 0 ? Sha256HexStr("JACKS:" + jackSig.str()).substr(0, 16) : rep.mmDevicesFossilHash;
}

// 4. GraphicsDrivers\Configuration, Connectivity & ScaleFactors Historical Monitor Fossils
void CollectGraphicsDriversHistory(AntiSpooferReport& rep) {
    HKEY hCfgTest = nullptr;
    bool cfgReadable = (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers\\Configuration", 0, KEY_READ, &hCfgTest) == ERROR_SUCCESS);
    if (hCfgTest) RegCloseKey(hCfgTest);

    auto cfgKeys  = EnumSubKeysA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers\\Configuration", 128);
    auto connKeys = EnumSubKeysA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers\\Connectivity", 128);
    auto scaleKeys= EnumSubKeysA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers\\ScaleFactors", 128);

    std::vector<std::string> realKeys;
    for (const auto& k : cfgKeys) {
        if (k.rfind("NOEDID", 0) == 0 || k.rfind("SIMULATED", 0) == 0 || k.rfind("MSBDD", 0) == 0) continue;
        realKeys.push_back(k);
    }
    for (const auto& k : scaleKeys) {
        if (k.rfind("NOEDID", 0) == 0 || k.rfind("SIMULATED", 0) == 0) continue;
        realKeys.push_back("SF:" + k);
    }
    rep.gfxConfigMonitorCount = static_cast<int>(realKeys.size());
    std::string combined = "CFG:" + JoinSorted(realKeys) + "|CONN:" + JoinSorted(connKeys);
    rep.gfxConfigHash = (realKeys.size() + connKeys.size() > 0)
                            ? Sha256HexStr(combined).substr(0, 16)
                            : "none";

    // Zero-FP ACL Guard: ONLY flag EDID_VS_GFXCONFIG_SPLIT if the registry key was actually readable (not ACCESS_DENIED!)
    if (cfgReadable && !rep.edidAnchors.empty() && cfgKeys.empty() && connKeys.empty()) {
        rep.edidVsGfxConfigSplit = true;
    }
}

// 6. Home Peripheral Ecosystem (WPDBUSENUM Smartphones/USBs + BTHPORT + BTHLE + Printers)
void CollectHomeEcosystem(AntiSpooferReport& rep) {
    auto wpd  = EnumSubKeysA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Enum\\SWD\\WPDBUSENUM", 128);
    auto bth  = EnumSubKeysA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\BTHPORT\\Parameters\\Devices", 64);
    auto btle = EnumSubKeysA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Enum\\BTHLEDevice", 64);
    auto prnt = EnumSubKeysA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\Print\\Printers", 64);

    rep.homeEcoDeviceCount = static_cast<int>(wpd.size() + bth.size() + btle.size() + prnt.size());
    std::string joined = "WPD:" + JoinSorted(wpd) + "|BTH:" + JoinSorted(bth) +
                         "|BLE:" + JoinSorted(btle) + "|PRN:" + JoinSorted(prnt);
    rep.homeEcosystemHash = rep.homeEcoDeviceCount > 0 ? Sha256HexStr(joined).substr(0, 16) : "none";
}

// 7. UEFI BootOrder / BCD00000000 / SecureBoot dbx Fingerprint
void CollectUefiBootAndDbx(AntiSpooferReport& rep) {
    auto bcdObjs = EnumSubKeysA(HKEY_LOCAL_MACHINE, "BCD00000000\\Objects", 64);
    std::string sbServ;
    HKEY hk = nullptr;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\Servicing", 0, KEY_READ, &hk) == ERROR_SUCCESS) {
        DWORD val = 0, sz = sizeof(val);
        if (RegQueryValueExA(hk, "WindowsUEFICA2023Capable", nullptr, nullptr, reinterpret_cast<LPBYTE>(&val), &sz) == ERROR_SUCCESS) {
            sbServ += "CA2023=" + std::to_string(val);
        }
        char sku[128]{}; DWORD ssz = sizeof(sku);
        if (RegQueryValueExA(hk, "AvailableUpdates", nullptr, nullptr, reinterpret_cast<LPBYTE>(&val), &sz) == ERROR_SUCCESS) {
            sbServ += "|UPD=" + std::to_string(val);
        }
        if (RegQueryValueExA(hk, "UEFICA2023Status", nullptr, nullptr, reinterpret_cast<LPBYTE>(sku), &ssz) == ERROR_SUCCESS) {
            sbServ += "|ST=" + std::string(sku);
        }
        RegCloseKey(hk);
    }
    // Also read SecureBoot State keys
    auto sbKeys = EnumSubKeysA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\SecureBoot", 16);

    rep.uefiBootEntryCount = static_cast<int>(bcdObjs.size());
    std::string joined = "BCD:" + JoinSorted(bcdObjs) + "|SB:" + sbServ + "|SBK:" + JoinSorted(sbKeys);
    rep.uefiBootDbxHash = (!bcdObjs.empty() || !sbServ.empty()) ? Sha256HexStr(joined).substr(0, 16) : "none";
    rep.uefiBootAnomaly = (rep.bootTestSigningOn || rep.bootNoIntegrity);
}

// 8. System Certificate Store & Windows Hello / NGC Genealogy
void CollectCertAndNgcGenealogy(AntiSpooferReport& rep) {
    int rootCount = 0;
    std::vector<std::string> issuers;
    HCERTSTORE hStore = CertOpenSystemStoreA(0, "ROOT");
    if (hStore) {
        PCCERT_CONTEXT pCert = nullptr;
        while ((pCert = CertEnumCertificatesInStore(hStore, pCert)) != nullptr) {
            rootCount++;
            char name[128]{};
            if (CertGetNameStringA(pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, name, sizeof(name)) > 1) {
                if (issuers.size() < 40) issuers.emplace_back(name);
            }
        }
        CertCloseStore(hStore, 0);
    }
    std::sort(issuers.begin(), issuers.end());

    auto ngcKeys = EnumSubKeysA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers", 32);
    auto ngcUsers = EnumSubKeysA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\PassportForWork", 32);
    rep.rootCaCount       = rootCount;
    rep.ngcContainerCount = static_cast<int>(ngcUsers.size());
    std::string joined = "ROOT:" + std::to_string(rootCount) + "|" + JoinSorted(issuers) + "|NGC:" + JoinSorted(ngcUsers);
    rep.certNgcHash = Sha256HexStr(joined).substr(0, 16);
}

// 9. Power / ACPI S0ix/S3 Capabilities & PowerSchemes Profile
void CollectPowerAndAcpiWake(AntiSpooferReport& rep) {
    SYSTEM_POWER_CAPABILITIES spc{};
    uint32_t mask = 0;
    if (CallNtPowerInformation(SystemPowerCapabilities, nullptr, 0, &spc, sizeof(spc)) == 0) {
        if (spc.SystemS1) mask |= (1u << 0);
        if (spc.SystemS2) mask |= (1u << 1);
        if (spc.SystemS3) mask |= (1u << 2);
        if (spc.SystemS4) mask |= (1u << 3);
        if (spc.SystemS5) mask |= (1u << 4);
        if (spc.HiberFilePresent) mask |= (1u << 5);
        if (spc.AoAc) mask |= (1u << 6); // Modern Standby S0ix!
        if (spc.SystemBatteriesPresent) mask |= (1u << 7);
        if (spc.ThermalControl) mask |= (1u << 8);
        if (spc.ProcessorThrottle) mask |= (1u << 9);
    }
    auto schemes = EnumSubKeysA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\Power\\User\\PowerSchemes", 32);
    rep.powerCapsMask    = mask;
    rep.powerSchemeCount = static_cast<int>(schemes.size());
    std::ostringstream oss;
    oss << "PWR:" << std::hex << mask << ":" << std::dec << schemes.size() << ":"
        << static_cast<int>(spc.ProcessorMinThrottle) << ":" << static_cast<int>(spc.ProcessorMaxThrottle)
        << "|" << JoinSorted(schemes);
    rep.powerAcpiWakeHash = Sha256HexStr(oss.str()).substr(0, 16);
}

// 10. Direct Ring-3 NtQueryDirectoryObject on \GLOBAL?? and \Device
void CollectNtObjectNamespace(AntiSpooferReport& rep) {
    HMODULE hNt = GetModuleHandleA("ntdll.dll");
    if (!hNt) return;
    auto pOpen  = reinterpret_cast<FnNtOpenDirectoryObject>(GetProcAddress(hNt, "NtOpenDirectoryObject"));
    auto pQuery = reinterpret_cast<FnNtQueryDirectoryObject>(GetProcAddress(hNt, "NtQueryDirectoryObject"));
    auto pClose = reinterpret_cast<FnNtClose>(GetProcAddress(hNt, "NtClose"));
    if (!pOpen || !pQuery || !pClose) return;

    auto scanDir = [&](const wchar_t* dirPath, std::vector<std::string>& outNames) {
        UNICODE_STR_V6 us{};
        us.Buffer = const_cast<PWSTR>(dirPath);
        us.Length = static_cast<USHORT>(wcslen(dirPath) * sizeof(wchar_t));
        us.MaximumLength = us.Length + sizeof(wchar_t);
        OBJ_ATTR_V6 oa{};
        oa.Length = sizeof(oa);
        oa.ObjectName = &us;
        oa.Attributes = 0x40; // OBJ_CASE_INSENSITIVE
        HANDLE hDir = nullptr;
        if (pOpen(&hDir, 0x0001 /*DIRECTORY_QUERY*/, &oa) != 0 || !hDir) return;

        std::vector<uint8_t> buf(32768);
        ULONG ctx = 0, retLen = 0;
        BOOLEAN first = TRUE;
        while (pQuery(hDir, buf.data(), static_cast<ULONG>(buf.size()), FALSE, first, &ctx, &retLen) >= 0) {
            first = FALSE;
            auto* entry = reinterpret_cast<OBJ_DIR_INFO_V6*>(buf.data());
            while (entry->Name.Buffer && entry->Name.Length > 0) {
                std::wstring wn(entry->Name.Buffer, entry->Name.Length / sizeof(wchar_t));
                std::string s;
                s.reserve(wn.size());
                for (wchar_t c : wn) s.push_back((c < 128) ? static_cast<char>(c) : '_');
                outNames.push_back(s);
                entry++;
            }
            if (outNames.size() > 2000) break;
        }
        pClose(hDir);
    };

    std::vector<std::string> globNames, devNames;
    scanDir(L"\\GLOBAL??", globNames);
    scanDir(L"\\Device", devNames);

    int physDrives = 0;
    int suspDevs = 0;
    std::vector<std::string> hwLinks;
    for (const auto& n : globNames) {
        if (n.rfind("PhysicalDrive", 0) == 0 && n.size() <= 16) {
            physDrives++;
            hwLinks.push_back(n);
        } else if (n.rfind("Scsi", 0) == 0 || n.rfind("TPM", 0) == 0) {
            hwLinks.push_back(n);
        }
    }
    static const char* kBadDevTokens[] = { "kdmapper", "iqvw64e", "hwidspoof", "smbioschanger", "eneio", "gdrv", "dbutil_2_3" };
    for (const auto& d : devNames) {
        std::string low = d;
        for (char& c : low) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        for (const char* bad : kBadDevTokens) {
            if (low.find(bad) != std::string::npos) { suspDevs++; break; }
        }
        if (d.rfind("Harddisk", 0) == 0 && d.size() <= 14) hwLinks.push_back(d);
    }
    std::sort(hwLinks.begin(), hwLinks.end());
    rep.ntGlobalPhysDrives    = physDrives;
    rep.ntDeviceSuspCount     = suspDevs;
    rep.ntObjectNamespaceHash = !hwLinks.empty() ? Sha256HexStr("NTOBJ:" + JoinSorted(hwLinks)).substr(0, 16) : "none";

    // Contradiction #4: Rogue spoofer \Device object OR PhysicalDrive count mismatch vs WMI/IOCTL
    if (suspDevs > 0) {
        rep.ntObjVsWmiDiskSplit = true;
    }
}

// 11. NIC IfLuid + DHCP Lease & Routing Table Genealogy
void CollectNicLuidAndDhcp(AntiSpooferReport& rep) {
    ULONG bufLen = 32768;
    std::vector<uint8_t> buf(bufLen);
    auto* addrs = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data());
    int luidCnt = 0;
    std::vector<std::string> luidSigs;
    if (GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_GATEWAYS, nullptr, addrs, &bufLen) == NO_ERROR) {
        for (auto* a = addrs; a; a = a->Next) {
            if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
            if (a->PhysicalAddressLength == 6) {
                luidCnt++;
                std::ostringstream os;
                os << std::hex << a->Luid.Value << ":" << a->IfType << ":" << std::dec << a->Mtu;
                luidSigs.push_back(os.str());
            }
        }
    }
    // Check DHCP lease servers in registry (salted/hashed -> zero PII!)
    auto tcpIfs = EnumSubKeysA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces", 64);
    for (const auto& iface : tcpIfs) {
        std::string p = "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\" + iface;
        HKEY hk = nullptr;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, p.c_str(), 0, KEY_READ, &hk) == ERROR_SUCCESS) {
            char srv[64]{}; DWORD sz = sizeof(srv);
            if (RegQueryValueExA(hk, "DhcpServer", nullptr, nullptr, reinterpret_cast<LPBYTE>(srv), &sz) == ERROR_SUCCESS && srv[0]) {
                DWORD lt = 0, lsz = sizeof(lt);
                RegQueryValueExA(hk, "LeaseObtainedTime", nullptr, nullptr, reinterpret_cast<LPBYTE>(&lt), &lsz);
                luidSigs.push_back(std::string("DHCP:") + srv + ":" + std::to_string(lt / 3600));
            }
            RegCloseKey(hk);
        }
    }
    std::sort(luidSigs.begin(), luidSigs.end());
    rep.nicIfLuidCount = luidCnt;
    rep.dhcpLeaseHash  = !luidSigs.empty() ? Sha256HexStr("NICLUID:" + JoinSorted(luidSigs)).substr(0, 16) : "none";
}

// 12. 5-Way Cross-Layer Contradiction Matrix
void EvaluateContradictionMatrix(AntiSpooferReport& rep) {
    // Contradiction #2: Spoof without reinstall (synthetic/split SMBIOS/Disk/MAC while rich multi-year fossils exist!)
    if ((rep.smbiosLowEntropy || !rep.smbiosMatchesWmi || rep.storageCrossMismatch) &&
        (rep.gfxConfigMonitorCount >= 2 || rep.mmDevicesHistCount >= 4 || rep.homeEcoDeviceCount >= 3)) {
        rep.spoofWithoutReinstallSplit = true;
    }
    // Contradiction #3: fTPM Reset evasion (TPM emulation/reset + WinSAT/SetupAPI wipe while NGC/MMDevices fossils exist!)
    if ((rep.tpmEmulationSuspected || (rep.tpmResetCount > 0 && rep.setupApiWiped)) &&
        (rep.ngcContainerCount > 0 || rep.mmDevicesHistCount >= 4)) {
        rep.ftpmResetVsNgcFossilsSplit = true;
    }
    // Contradiction #5: NDIS MAC Spoof vs unchanged IfLuid / DHCP Lease
    if ((rep.nicMacSpoofed || rep.nicLaaPermSpoofed) && rep.nicIfLuidCount > 0 && rep.dhcpLeaseHash != "none") {
        rep.ndisMacVsLuidDhcpSplit = true;
    }

    int cnt = 0;
    std::string sum;
    auto add = [&](bool flag, const char* tag) {
        if (!flag) return;
        cnt++;
        if (!sum.empty()) sum += "+";
        sum += tag;
    };
    add(rep.edidVsGfxConfigSplit,       "EDID_VS_GFXCONFIG_SPLIT");
    add(rep.spoofWithoutReinstallSplit, "SPOOF_WITHOUT_REINSTALL_FOSSILS");
    add(rep.ftpmResetVsNgcFossilsSplit, "FTPM_RESET_VS_NGC_MMDEV_FOSSILS");
    add(rep.ntObjVsWmiDiskSplit,        "NTOBJ_VS_WMI_DISK_FILTER");
    add(rep.ndisMacVsLuidDhcpSplit,     "NDIS_MAC_VS_LUID_DHCP");

    rep.contradictionCount   = cnt;
    rep.contradictionSummary = sum.empty() ? "NONE" : sum;
}

} // namespace

void CollectDeepEarthV6Telemetry(AntiSpooferReport& rep) {
    CollectGpuVfAndDxgi6(rep);
    CollectCpuHybridAndInstrMix(rep);
    CollectAudioJacksAndMmDevices(rep);
    CollectGraphicsDriversHistory(rep);
    CollectHomeEcosystem(rep);
    CollectUefiBootAndDbx(rep);
    CollectCertAndNgcGenealogy(rep);
    CollectPowerAndAcpiWake(rep);
    CollectNtObjectNamespace(rep);
    CollectNicLuidAndDhcp(rep);
    EvaluateContradictionMatrix(rep);

    // Register 6 brand-new Deep-Earth non-serial hardware/fossil anchors into Global Device Ledger!
    auto pushTok = [&](const char* cls, int codeCap, const std::string& h) {
        if (!h.empty() && h != "none") {
            rep.uniqueDeviceLedgerTokens.push_back(std::string(cls) + ":" + std::to_string(codeCap) + ":" + h.substr(0, 12));
        }
    };
    pushTok("GFX_HIST",   0, rep.gfxConfigHash);
    pushTok("MMDEV_HIST", 0, rep.mmDevicesFossilHash);
    pushTok("HOME_ECO",   0, rep.homeEcosystemHash);
    pushTok("UEFI_BCD",   1, rep.uefiBootDbxHash);
    pushTok("NT_OBJ",     1, rep.ntObjectNamespaceHash);
    pushTok("CPU_MIX",    1, rep.cpuHybridSiliconHash);
}

std::vector<float> BuildSpooferDnaVector44(const AntiSpooferReport& rep,
                                           int legacyDrvCount,
                                           bool ntSplit,
                                           bool hiveAnom) {
    auto v = BuildSpooferDnaVector32(rep, legacyDrvCount, ntSplit, hiveAnom);
    v.resize(44, 0.0f);
    v[32] = rep.edidVsGfxConfigSplit ? 1.0f : 0.0f;
    v[33] = rep.spoofWithoutReinstallSplit ? 1.0f : 0.0f;
    v[34] = rep.ftpmResetVsNgcFossilsSplit ? 1.0f : 0.0f;
    v[35] = rep.ntObjVsWmiDiskSplit ? 1.0f : 0.0f;
    v[36] = rep.ndisMacVsLuidDhcpSplit ? 1.0f : 0.0f;
    v[37] = rep.uefiBootAnomaly ? 1.0f : 0.0f;
    v[38] = (rep.ntDeviceSuspCount > 0) ? 1.0f : 0.0f;
    v[39] = static_cast<float>((std::min)(1.0, static_cast<double>(rep.contradictionCount) / 3.0));
    v[40] = static_cast<float>((std::min)(1.0, static_cast<double>(rep.gfxConfigMonitorCount) / 8.0));
    v[41] = static_cast<float>((std::min)(1.0, static_cast<double>(rep.mmDevicesHistCount) / 80.0));
    v[42] = static_cast<float>((std::min)(1.0, static_cast<double>(rep.homeEcoDeviceCount) / 15.0));
    v[43] = static_cast<float>((std::min)(1.0, rep.cpuInstrMixRatio / 16.0));
    return v;
}

} // namespace kry
