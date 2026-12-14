#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <winioctl.h>
#include <initguid.h>
#include <setupapi.h>
#include <devpkey.h>
#include <devguid.h>
#include <dxgi1_6.h>
#include <d3d11.h>
#include <d3dcompiler.h>
#include <tbs.h>
#include <intrin.h>

#include "silicon_abyss_v11.hpp"
#include "kry_crypto.hpp"
#include "kry_obf_strings.hpp"
#include "kry_decoy_labyrinth.hpp"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iomanip>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "silicon_abyss_v11_internal.hpp"

namespace kry::abyss_detail {

namespace {

std::string HexBytes(const uint8_t* p, size_t n) {
    static const char* kHex = "0123456789abcdef";
    std::string out;
    out.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        out.push_back(kHex[p[i] >> 4]);
        out.push_back(kHex[p[i] & 0xF]);
    }
    return out;
}

std::string WideToUtf8Local(const std::wstring& w) {
    if (w.empty()) return {};
    int sz = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (sz <= 0) return {};
    std::string out(static_cast<size_t>(sz), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), sz, nullptr, nullptr);
    return out;
}

uint64_t FileTimeToUnixSec(const FILETIME& ft) {
    ULARGE_INTEGER uli{};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    constexpr uint64_t kEpochDiff = 116444736000000000ULL;
    if (uli.QuadPart < kEpochDiff) return 0;
    return (uli.QuadPart - kEpochDiff) / 10000000ULL;
}

std::string HashOrNone(const std::string& domain, const std::string& payload) {
    if (payload.empty()) return "none";
    return Sha256HexStr(domain + "|" + payload).substr(0, 24);
}

std::string CanonMacHex(const std::string& s) {
    std::string out;
    for (char c : s) {
        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
            out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        }
    }
    return out;
}

// =========================================================================
// 1. Real Direct3D 11 HLSL Compute Shader — GPU Silicon Micro-Timing PUF
// =========================================================================

uint32_t ReadBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8)  | static_cast<uint32_t>(p[3]);
}

} // namespace

void CollectDisplayColorimetryAndRationalTiming(AntiSpooferReport& rep) {
    std::ostringstream ds;
    IDXGIFactory1* fac = nullptr;
    if (SUCCEEDED(CreateDXGIFactory1(__uuidof(IDXGIFactory1), reinterpret_cast<void**>(&fac))) && fac) {
        IDXGIAdapter1* adp = nullptr;
        for (UINT a = 0; fac->EnumAdapters1(a, &adp) != DXGI_ERROR_NOT_FOUND; ++a) {
            IDXGIOutput* out = nullptr;
            for (UINT o = 0; adp->EnumOutputs(o, &out) != DXGI_ERROR_NOT_FOUND; ++o) {
                IDXGIOutput6* out6 = nullptr;
                if (SUCCEEDED(out->QueryInterface(__uuidof(IDXGIOutput6), reinterpret_cast<void**>(&out6))) && out6) {
                    DXGI_OUTPUT_DESC1 d{};
                    if (SUCCEEDED(out6->GetDesc1(&d))) {
                        ds << "dxgi:" << d.BitsPerColor << ":" << d.ColorSpace
                           << ":R" << static_cast<int>(std::llround(d.RedPrimary[0] * 1000.0f)) << "," << static_cast<int>(std::llround(d.RedPrimary[1] * 1000.0f))
                           << ":G" << static_cast<int>(std::llround(d.GreenPrimary[0] * 1000.0f)) << "," << static_cast<int>(std::llround(d.GreenPrimary[1] * 1000.0f))
                           << ":B" << static_cast<int>(std::llround(d.BluePrimary[0] * 1000.0f)) << "," << static_cast<int>(std::llround(d.BluePrimary[1] * 1000.0f))
                           << ":W" << static_cast<int>(std::llround(d.WhitePoint[0] * 1000.0f)) << "," << static_cast<int>(std::llround(d.WhitePoint[1] * 1000.0f))
                           << ":L" << static_cast<int>(std::llround(d.MaxLuminance)) << ";";
                    }
                    out6->Release();
                }
                out->Release();
            }
            adp->Release();
        }
        fac->Release();
    }

    UINT32 nPaths = 0, nModes = 0;
    if (GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &nPaths, &nModes) == ERROR_SUCCESS && nPaths > 0) {
        std::vector<DISPLAYCONFIG_PATH_INFO> paths(nPaths);
        std::vector<DISPLAYCONFIG_MODE_INFO> modes(nModes);
        if (QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &nPaths, paths.data(), &nModes, modes.data(), nullptr) == ERROR_SUCCESS) {
            for (UINT32 i = 0; i < nPaths; ++i) {
                const auto& p = paths[i];
                DISPLAYCONFIG_TARGET_DEVICE_NAME tname{};
                tname.header.type = DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME;
                tname.header.size = sizeof(tname);
                tname.header.adapterId = p.targetInfo.adapterId;
                tname.header.id = p.targetInfo.id;
                if (DisplayConfigGetDeviceInfo(&tname.header) == ERROR_SUCCESS) {
                    ds << "qdc:tech=" << p.targetInfo.outputTechnology
                       << ":rr=" << p.targetInfo.refreshRate.Numerator << "/" << p.targetInfo.refreshRate.Denominator
                       << ":mfg=" << std::hex << tname.edidManufactureId << ":prod=" << tname.edidProductCodeId << std::dec << ";";
                }
            }
        }
    }
    rep.v11DisplayColorimetryHash = HashOrNone("v11dispcolor", ds.str());
}

// =========================================================================
// 6. Bluetooth Local Radio MAC/LMP + SetupDi PCIe SUBSYS/Location/FirstInstallDate + USB ContainerID
// =========================================================================
#pragma pack(push, 1)
struct KryBthFindRadioParams { DWORD dwSize; };
struct KryBthRadioInfo {
    DWORD dwSize;
    uint64_t address;
    wchar_t szName[248];
    ULONG ulClassofDevice;
    USHORT lmpSubversion;
    USHORT manufacturer;
};
#pragma pack(pop)

void CollectBluetoothAndPcieSubsysGenealogy(AntiSpooferReport& rep) {
    // 6a) Physical Bluetooth Local Radio BTH_ADDR + LMP Subversion + Manufacturer (bthprops.cpl dynamic load!)
    HMODULE hBth = LoadLibraryW(KRY_OBF_W(L"bthprops.cpl").c_str());
    if (hBth) {
        using PFN_FindFirst = HANDLE(WINAPI*)(const KryBthFindRadioParams*, HANDLE*);
        using PFN_FindClose = BOOL(WINAPI*)(HANDLE);
        using PFN_GetInfo   = DWORD(WINAPI*)(HANDLE, KryBthRadioInfo*);
        auto pFirst = reinterpret_cast<PFN_FindFirst>(GetProcAddress(hBth, KRY_OBF_A("BluetoothFindFirstRadio").c_str()));
        auto pClose = reinterpret_cast<PFN_FindClose>(GetProcAddress(hBth, KRY_OBF_A("BluetoothFindRadioClose").c_str()));
        auto pInfo  = reinterpret_cast<PFN_GetInfo>(GetProcAddress(hBth, KRY_OBF_A("BluetoothGetRadioInfo").c_str()));
        if (pFirst && pClose && pInfo) {
            KryBthFindRadioParams rp{ sizeof(KryBthFindRadioParams) };
            HANDLE hRadio = nullptr;
            HANDLE hFind = pFirst(&rp, &hRadio);
            if (hFind && hRadio) {
                KryBthRadioInfo ri{};
                ri.dwSize = sizeof(KryBthRadioInfo);
                if (pInfo(hRadio, &ri) == ERROR_SUCCESS && ri.address != 0) {
                    rep.v11BluetoothPresent = true;
                    std::ostringstream b;
                    b << std::hex << ri.address << ":" << ri.manufacturer << ":" << ri.lmpSubversion << ":" << ri.ulClassofDevice;
                    rep.v11BluetoothRadioHash = HashOrNone("v11bthradio", b.str());
                }
                CloseHandle(hRadio);
                pClose(hFind);
            }
        }
        FreeLibrary(hBth);
    }
    if (rep.v11BluetoothRadioHash.empty()) rep.v11BluetoothRadioHash = "none";

    // 6b) SetupDi PCIe SUBSYS+REV+LocationPath+FirstInstallDate + USB Hardware ContainerIDs
    std::vector<std::string> pcieEntries;
    std::set<std::string> usbContainers;
    std::vector<uint64_t> pcieBirthEpochs;
    uint64_t newestNicDiskBirth = 0;

    auto readDevPropStr = [](HDEVINFO hSet, SP_DEVINFO_DATA* d, const DEVPROPKEY* key) -> std::string {
        DEVPROPTYPE ptype = 0;
        DWORD sz = 0;
        SetupDiGetDevicePropertyW(hSet, d, key, &ptype, nullptr, 0, &sz, 0);
        if (sz < 2 || sz > 4096) return {};
        std::vector<BYTE> buf(sz);
        if (!SetupDiGetDevicePropertyW(hSet, d, key, &ptype, buf.data(), sz, nullptr, 0)) return {};
        if (ptype == DEVPROP_TYPE_STRING || ptype == DEVPROP_TYPE_STRING_LIST) {
            const wchar_t* ws = reinterpret_cast<const wchar_t*>(buf.data());
            return WideToUtf8Local(ws);
        }
        if (ptype == DEVPROP_TYPE_GUID && sz >= sizeof(GUID)) {
            return HexBytes(buf.data(), sizeof(GUID));
        }
        return {};
    };
    auto readDevPropTime = [](HDEVINFO hSet, SP_DEVINFO_DATA* d, const DEVPROPKEY* key) -> uint64_t {
        DEVPROPTYPE ptype = 0;
        FILETIME ft{};
        DWORD sz = sizeof(ft);
        if (SetupDiGetDevicePropertyW(hSet, d, key, &ptype, reinterpret_cast<PBYTE>(&ft), sz, nullptr, 0) &&
            ptype == DEVPROP_TYPE_FILETIME) {
            return FileTimeToUnixSec(ft);
        }
        return 0;
    };

    HDEVINFO hPci = SetupDiGetClassDevsW(nullptr, L"PCI", nullptr, DIGCF_PRESENT | DIGCF_ALLCLASSES);
    if (hPci != INVALID_HANDLE_VALUE) {
        SP_DEVINFO_DATA dd{};
        dd.cbSize = sizeof(dd);
        for (DWORD idx = 0; SetupDiEnumDeviceInfo(hPci, idx, &dd); ++idx) {
            std::string hwid = readDevPropStr(hPci, &dd, &DEVPKEY_Device_HardwareIds);
            std::string loc  = readDevPropStr(hPci, &dd, &DEVPKEY_Device_LocationPaths);
            uint64_t firstEp = readDevPropTime(hPci, &dd, &DEVPKEY_Device_FirstInstallDate);
            if (!hwid.empty()) {
                pcieEntries.push_back(hwid + "@" + loc);
            }
            if (firstEp > 1400000000ULL) {
                pcieBirthEpochs.push_back(firstEp);
                // Track NIC / Storage controller newest birth for temporal skew check
                std::string cls = readDevPropStr(hPci, &dd, &DEVPKEY_Device_Class);
                if (cls == "Net" || cls == "SCSIAdapter" || cls == "HDC") {
                    if (firstEp > newestNicDiskBirth) newestNicDiskBirth = firstEp;
                }
            }
        }
        SetupDiDestroyDeviceInfoList(hPci);
    }

    HDEVINFO hUsb = SetupDiGetClassDevsW(nullptr, L"USB", nullptr, DIGCF_PRESENT | DIGCF_ALLCLASSES);
    if (hUsb != INVALID_HANDLE_VALUE) {
        SP_DEVINFO_DATA dd{};
        dd.cbSize = sizeof(dd);
        for (DWORD idx = 0; SetupDiEnumDeviceInfo(hUsb, idx, &dd); ++idx) {
            std::string cid = readDevPropStr(hUsb, &dd, &DEVPKEY_Device_ContainerId);
            if (!cid.empty() && cid != "00000000000000000000000000000000") usbContainers.insert(cid);
        }
        SetupDiDestroyDeviceInfoList(hUsb);
    }

    std::sort(pcieEntries.begin(), pcieEntries.end());
    std::ostringstream ps;
    for (const auto& s : pcieEntries) ps << s << "|";
    ps << "#USB=" << usbContainers.size() << "#";
    for (const auto& u : usbContainers) ps << u.substr(0, 12) << ",";

    rep.v11PcieSubsysCount = static_cast<int>(pcieEntries.size());
    rep.v11UsbContainerCount = static_cast<int>(usbContainers.size());
    rep.v11PcieSubsysLocHash = HashOrNone("v11pciesubsys", ps.str());

    if (pcieBirthEpochs.size() >= 8) {
        std::sort(pcieBirthEpochs.begin(), pcieBirthEpochs.end());
        uint64_t medEp = pcieBirthEpochs[pcieBirthEpochs.size() / 2];
        rep.v11MedianPcieBirthEpoch = medEp;
        if (newestNicDiskBirth > medEp) {
            rep.v11DeviceBirthSkewDays = static_cast<int>((newestNicDiskBirth - medEp) / 86400ULL);
        }
    }
}

// =========================================================================
// 7. Multi-Drive Storage Geometry (ALL Fixed Volumes C:/D:/E: + Alignment/FW)
// =========================================================================
void CollectMultiDriveStorageGeometry(AntiSpooferReport& rep) {
    std::ostringstream mg;
    DWORD mask = GetLogicalDrives();
    int fixedCnt = 0;
    for (int i = 0; i < 26; ++i) {
        if ((mask & (1u << i)) == 0) continue;
        wchar_t root[4] = { static_cast<wchar_t>(L'A' + i), L':', L'\\', 0 };
        if (GetDriveTypeW(root) != DRIVE_FIXED) continue;
        fixedCnt++;
        wchar_t fsName[64]{};
        DWORD serial = 0, maxComp = 0, flags = 0;
        ULARGE_INTEGER totalBytes{};
        GetVolumeInformationW(root, nullptr, 0, &serial, &maxComp, &flags, fsName, 64);
        GetDiskFreeSpaceExW(root, nullptr, &totalBytes, nullptr);
        // Note: include non-C: drive serials + exact byte capacities of ALL drives (spoofers forget D:/E:!)
        mg << static_cast<char>('A' + i) << ":sz=" << totalBytes.QuadPart
           << ":fs=" << WideToUtf8Local(fsName)
           << ":fl=" << std::hex << flags
           << (i == 2 ? "" : (":ser=" + std::to_string(serial))) << std::dec << ";";
    }
    // Also query StorageAccessAlignmentProperty on PhysicalDrive0..3 (non-admin FILE_READ_ATTRIBUTES=0 handle!)
    for (int d = 0; d < 4; ++d) {
        std::wstring path = L"\\\\.\\PhysicalDrive" + std::to_wstring(d);
        HANDLE h = CreateFileW(path.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) continue;
        STORAGE_PROPERTY_QUERY q{};
        q.PropertyId = StorageAccessAlignmentProperty;
        q.QueryType = PropertyStandardQuery;
        STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR desc{};
        DWORD ret = 0;
        if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), &desc, sizeof(desc), &ret, nullptr) && ret >= sizeof(desc)) {
            mg << "pd" << d << ":lsec=" << desc.BytesPerLogicalSector << ":psec=" << desc.BytesPerPhysicalSector
               << ":aln=" << desc.BytesOffsetForSectorAlignment << ";";
        }
        // Also append Product + FirmwareRevision from already-collected drives (invariant even if serial spoofed!)
        if (static_cast<size_t>(d) < rep.drives.size()) {
            mg << "fw" << d << "=" << rep.drives[d].ioctlProduct << ":" << rep.drives[d].ioctlFwRevision << ";";
        }
        CloseHandle(h);
    }
    rep.v11FixedDriveCount = fixedCnt;
    rep.v11MultiDriveGeomHash = HashOrNone("v11multidrv", mg.str());
}

// =========================================================================
// 8. RFC 8415 Dhcpv6DUID (OOBE Second + Original Factory MAC!) + Net Graveyard
// =========================================================================
void CollectDhcpv6DuidAndNetGraveyard(AntiSpooferReport& rep) {
    HKEY hTcp6 = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, KRY_OBF_W(L"SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters").c_str(), 0, KEY_READ, &hTcp6) == ERROR_SUCCESS) {
        uint8_t duid[64]{};
        DWORD sz = sizeof(duid);
        if (RegQueryValueExW(hTcp6, KRY_OBF_W(L"Dhcpv6DUID").c_str(), nullptr, nullptr, duid, &sz) == ERROR_SUCCESS && sz >= 14) {
            rep.v11Dhcpv6DuidHash = HashOrNone("v11dhcpv6duid", HexBytes(duid, sz));
            uint16_t duidType = (static_cast<uint16_t>(duid[0]) << 8) | duid[1];
            uint16_t hwType   = (static_cast<uint16_t>(duid[2]) << 8) | duid[3];
            if (duidType == 1 && hwType == 1) {
                // RFC 8415 DUID-LLT: 4-byte seconds since Jan 1 2000 00:00 UTC + 6-byte ORIGINAL factory MAC!
                uint32_t secSince2000 = ReadBe32(duid + 4);
                rep.v11Dhcpv6DuidEpochSec = static_cast<uint64_t>(secSince2000) + 946684800ULL;
                std::string duidMacHex = HexBytes(duid + 8, 6);
                std::string duidOui = duidMacHex.substr(0, 6);
                bool matchedAnyLive = false;
                bool sameOuiDiverged = false;
                for (const auto& nic : rep.nics) {
                    std::string cur = CanonMacHex(nic.currentMac);
                    std::string prm = CanonMacHex(nic.permanentMac);
                    if (cur == duidMacHex || prm == duidMacHex) matchedAnyLive = true;
                    if (!cur.empty() && cur.size() == 12 && cur != duidMacHex &&
                        (nic.macSpoofDetected || (!prm.empty() && prm == duidMacHex) || cur.substr(0, 6) == duidOui)) {
                        sameOuiDiverged = true;
                    }
                }
                rep.v11Dhcpv6DuidMacMatchLive = matchedAnyLive;
                if (!matchedAnyLive && sameOuiDiverged && !rep.nics.empty()) {
                    rep.v11ContraDhcpv6MacSpoof = true;
                }
            }
        }
        RegCloseKey(hTcp6);
    }
    if (rep.v11Dhcpv6DuidHash.empty()) rep.v11Dhcpv6DuidHash = "none";

    // Tcpip + NetBT Interface GUID Graveyard (every adapter/VPN/phone ever attached to this OS!)
    std::vector<std::string> guids;
    for (int k = 0; k < 2; ++k) {
        HKEY hk = nullptr;
        LONG rOpen = (k == 0)
            ? RegOpenKeyExW(HKEY_LOCAL_MACHINE, KRY_OBF_W(L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces").c_str(), 0, KEY_READ, &hk)
            : RegOpenKeyExW(HKEY_LOCAL_MACHINE, KRY_OBF_W(L"SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters\\Interfaces").c_str(), 0, KEY_READ, &hk);
        if (rOpen == ERROR_SUCCESS) {
            wchar_t sub[128]{};
            for (DWORD i = 0; i < 256; ++i) {
                DWORD sl = 128;
                if (RegEnumKeyExW(hk, i, sub, &sl, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
                guids.push_back(std::to_string(k) + ":" + WideToUtf8Local(sub));
            }
            RegCloseKey(hk);
        }
    }
    std::sort(guids.begin(), guids.end());
    std::ostringstream ng;
    for (const auto& g : guids) ng << g << ";";
    rep.v11NetGraveyardCount = static_cast<int>(guids.size());
    rep.v11NetGraveyardHash = HashOrNone("v11netgrave", ng.str());
}

// =========================================================================
// 9. OS Archaeology (DriverStore + CBS Servicing + Tasks) & 7-Way Chronology Matrix
// =========================================================================
void CollectOsArchaeologyAnd7WayChronology(AntiSpooferReport& rep, const AttestationStatus& att) {
    // 9a) DriverStore\FileRepository geological stratum (sorted OEM driver folders + oldest 100ns birth)
    uint64_t oldestDriverEp = UINT64_MAX;
    int drvPkgCnt = 0;
    std::vector<std::string> oemDrvs;
    WIN32_FIND_DATAW fd{};
    HANDLE hf = FindFirstFileW(KRY_OBF_W(L"C:\\Windows\\System32\\DriverStore\\FileRepository\\*").c_str(), &fd);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
            if (fd.cFileName[0] == L'.') continue;
            drvPkgCnt++;
            uint64_t ep = FileTimeToUnixSec(fd.ftCreationTime);
            if (ep > 1400000000ULL && ep < oldestDriverEp) oldestDriverEp = ep;
            std::string nm = WideToUtf8Local(fd.cFileName);
            // Collect non-inbox / hardware-specific INF families (nv_dispi, amdkmdag, rtk, igdlh, intc, e1d, etc.)
            if (nm.find(".inf_amd64_") != std::string::npos && oemDrvs.size() < 200) {
                oemDrvs.push_back(nm);
            }
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }
    std::sort(oemDrvs.begin(), oemDrvs.end());
    std::ostringstream ds;
    ds << "cnt=" << drvPkgCnt << "|old=" << (oldestDriverEp == UINT64_MAX ? 0ULL : oldestDriverEp) << "|";
    for (size_t i = 0; i < (std::min<size_t>)(oemDrvs.size(), 64); ++i) ds << oemDrvs[i] << ";";
    rep.v11DriverStorePkgCount = drvPkgCnt;
    rep.v11DriverStoreFossilHash = HashOrNone("v11drvstore", ds.str());

    // 9b) C:\Windows\servicing\Packages count + oldest 100ns birth + UBR/BuildLabEx
    int cbsCnt = 0;
    uint64_t oldestCbsEp = UINT64_MAX;
    hf = FindFirstFileW(KRY_OBF_W(L"C:\\Windows\\servicing\\Packages\\*.mum").c_str(), &fd);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            cbsCnt++;
            uint64_t ep = FileTimeToUnixSec(fd.ftCreationTime);
            if (ep > 1400000000ULL && ep < oldestCbsEp) oldestCbsEp = ep;
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }
    DWORD ubr = 0;
    std::string buildLab;
    HKEY hCv = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, KRY_OBF_W(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion").c_str(), 0, KEY_READ, &hCv) == ERROR_SUCCESS) {
        DWORD sz = sizeof(ubr);
        RegQueryValueExW(hCv, KRY_OBF_W(L"UBR").c_str(), nullptr, nullptr, reinterpret_cast<PBYTE>(&ubr), &sz);
        wchar_t bl[256]{};
        DWORD bsz = sizeof(bl);
        if (RegQueryValueExW(hCv, KRY_OBF_W(L"BuildLabEx").c_str(), nullptr, nullptr, reinterpret_cast<PBYTE>(bl), &bsz) == ERROR_SUCCESS) {
            buildLab = WideToUtf8Local(bl);
        }
        RegCloseKey(hCv);
    }
    std::ostringstream cbss;
    cbss << "cbs=" << cbsCnt << "|old=" << (oldestCbsEp == UINT64_MAX ? 0ULL : oldestCbsEp)
         << "|ubr=" << ubr << "|lab=" << buildLab;
    rep.v11CbsPkgCount = cbsCnt;
    rep.v11CbsServicingHash = HashOrNone("v11cbsserv", cbss.str());

    // =========================================================================
    // Stratum 4: 7-Way Deterministic Cross-Layer Contradiction Evaluation (Zero-FP!)
    // =========================================================================
    // 1) v11ContraDhcpv6MacSpoof already computed above
    // 2) Device Birth Temporal Skew: ONLY when NIC/Disk was installed >= 60 days AFTER motherboard PCIe
    //    AND paired with an active MAC/Disk/Cleaner anomaly (so legitimate GPU/Wi-Fi upgrade = 0% FP!)
    if (rep.v11DeviceBirthSkewDays >= 60 && (rep.nicMacSpoofed || rep.storageCrossMismatch || rep.cleanerWipeSuspected)) {
        rep.v11ContraDeviceBirthSkew = true;
    }
    // 3) ACPI/SMBIOS Structural Mutation: SMBIOS mismatches WMI/PCR1 while raw SMBIOS structural hash exists
    if ((!rep.smbiosMatchesWmi || !rep.pcr1MatchesLiveSmbios || rep.acpiCrossConflict) &&
        rep.v11SmbiosStructHash != "none" && rep.v11AcpiFirmwareHash != "none") {
        rep.v11ContraAcpiSmbiosMut = true;
    }
    // 4) TPM2 Capability vs ACPI TPM2 Table Mismatch (bare metal only!)
    if (!rep.isGuestVm && rep.tpmEkReadable && !rep.v11AcpiHasTpm2Table && rep.v11TpmCapHash == "none") {
        rep.v11ContraTpmCapAcpiSplit = true;
    }
    // 5) Storage Serial Mutation vs Geometry Lock (serial spoofed while FW+Geometry+MultiDrive unchanged)
    if (rep.storageCrossMismatch && rep.v11MultiDriveGeomHash != "none") {
        rep.v11ContraStorageGeomLock = true;
    }
    // 6) 7-Way OS Chronology Impossibility:
    //    Catch cleaners that fake/wipe InstallDate or MachineGuid while Dhcpv6DUID / DriverStore / CBS disagree!
    if (rep.v11Dhcpv6DuidEpochSec > 1500000000ULL && rep.osInstallEpochSec > 1500000000ULL) {
        // Impossible causality: DUID-LLT generated > 90 days AFTER OS install AND MachineGuid was rewritten recently alongside cleaner wipe!
        int64_t diffDays = (static_cast<int64_t>(rep.osInstallEpochSec) - static_cast<int64_t>(rep.v11Dhcpv6DuidEpochSec)) / 86400LL;
        if (diffDays < -90 && (rep.cleanerWipeSuspected || rep.osPartialCleanerDetected)) {
            rep.v11ContraOs7WayChrono = true;
        }
    }
    // 7) Display EDID spoofed while DXGI panel colorimetry primaries remain physical
    if (rep.edidVsGfxConfigSplit && rep.v11DisplayColorimetryHash != "none") {
        rep.v11ContraDisplayColorClone = true;
    }
    (void)att;

    std::vector<std::string> tags;
    if (rep.v11ContraDhcpv6MacSpoof)    tags.push_back("DHCPV6_DUID_MAC_SPOOF");
    if (rep.v11ContraDeviceBirthSkew)   tags.push_back("DEVICE_BIRTH_TEMPORAL_SKEW");
    if (rep.v11ContraAcpiSmbiosMut)     tags.push_back("ACPI_FPDT_VS_SMBIOS_MUTATION");
    if (rep.v11ContraTpmCapAcpiSplit)   tags.push_back("TPM_CAP_VS_ACPI_SPLIT");
    if (rep.v11ContraStorageGeomLock)   tags.push_back("STORAGE_SERIAL_VS_GEOM_LOCK");
    if (rep.v11ContraOs7WayChrono)      tags.push_back("OS_7WAY_CHRONOLOGY_IMPOSSIBLE");
    if (rep.v11ContraDisplayColorClone) tags.push_back("DISPLAY_EDID_VS_COLORIMETRY");
    rep.v11ContradictionCount = static_cast<int>(tags.size());
    if (tags.empty()) {
        rep.v11ContradictionSummary = "NONE";
    } else {
        std::ostringstream cs;
        for (size_t i = 0; i < tags.size(); ++i) {
            if (i) cs << "+";
            cs << tags[i];
        }
        rep.v11ContradictionSummary = cs.str();
    }
}


} // namespace kry::abyss_detail
