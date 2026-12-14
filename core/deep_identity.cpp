#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <SetupAPI.h>
#include <devguid.h>
#include <mmdeviceapi.h>
#include <functiondiscoverykeys_devpkey.h>
#include <intrin.h>
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

#include "deep_identity.hpp"
#include "kry_crypto.hpp"

namespace kry {

namespace {

std::string WideToUtf8Id(const std::wstring& w) {
    if (w.empty()) return {};
    int need = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (need <= 0) return {};
    std::string out(need, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), out.data(), need, nullptr, nullptr);
    return out;
}

std::string Hash16(const std::string& s) {
    if (s.empty()) return {};
    return Sha256HexStr(s).substr(0, 16);
}

// 1. PCIe Bus/Device/Function & Subsystem Topology Tree
void CollectPcieTopology(AntiSpooferReport& out) {
    HDEVINFO hDev = SetupDiGetClassDevsW(nullptr, L"PCI", nullptr, DIGCF_ALLCLASSES | DIGCF_PRESENT);
    if (hDev == INVALID_HANDLE_VALUE) return;

    SP_DEVINFO_DATA dd{};
    dd.cbSize = sizeof(dd);
    std::vector<std::string> entries;
    for (DWORD i = 0; SetupDiEnumDeviceInfo(hDev, i, &dd); ++i) {
        wchar_t hwId[512] = {};
        wchar_t loc[256]  = {};
        DWORD busNum = 0, addr = 0;
        SetupDiGetDeviceRegistryPropertyW(hDev, &dd, SPDRP_HARDWAREID, nullptr, reinterpret_cast<PBYTE>(hwId), sizeof(hwId), nullptr);
        SetupDiGetDeviceRegistryPropertyW(hDev, &dd, SPDRP_LOCATION_INFORMATION, nullptr, reinterpret_cast<PBYTE>(loc), sizeof(loc), nullptr);
        SetupDiGetDeviceRegistryPropertyW(hDev, &dd, SPDRP_BUSNUMBER, nullptr, reinterpret_cast<PBYTE>(&busNum), sizeof(busNum), nullptr);
        SetupDiGetDeviceRegistryPropertyW(hDev, &dd, SPDRP_ADDRESS, nullptr, reinterpret_cast<PBYTE>(&addr), sizeof(addr), nullptr);

        std::string hStr = WideToUtf8Id(hwId);
        if (hStr.empty()) continue;
        std::ostringstream row;
        row << "B" << busNum << "A" << std::hex << addr << std::dec << ":" << hStr.substr(0, (std::min<size_t>)(48, hStr.size()));
        entries.push_back(row.str());
    }
    SetupDiDestroyDeviceInfoList(hDev);

    std::sort(entries.begin(), entries.end());
    out.pcieSlotCount = static_cast<int>(entries.size());
    std::string joined;
    for (const auto& e : entries) joined += e + "|";
    out.pcieTopoHash = Hash16(joined);
}

// 2. Full ACPI Table Directory & Exact Table-Size Vector
void CollectAcpiTableDirectory(AntiSpooferReport& out) {
    UINT need = EnumSystemFirmwareTables('ACPI', nullptr, 0);
    if (need < 4 || need > 65536) return;
    std::vector<DWORD> ids(need / sizeof(DWORD), 0);
    UINT got = EnumSystemFirmwareTables('ACPI', ids.data(), need);
    size_t cnt = got / sizeof(DWORD);
    if (cnt == 0) return;

    std::vector<std::string> sigs;
    sigs.reserve(cnt);
    uint32_t totalBytes = 0;
    for (size_t i = 0; i < cnt; ++i) {
        UINT tsz = GetSystemFirmwareTable('ACPI', ids[i], nullptr, 0);
        totalBytes += tsz;
        char name[5] = {};
        std::memcpy(name, &ids[i], 4);
        for (int k = 0; k < 4; ++k) {
            if (static_cast<unsigned char>(name[k]) < 0x20 || static_cast<unsigned char>(name[k]) > 0x7E) name[k] = '_';
        }
        sigs.push_back(std::string(name) + ":" + std::to_string(tsz));
    }
    std::sort(sigs.begin(), sigs.end());
    out.acpiDirTableCount = static_cast<int>(sigs.size());
    out.acpiDirTotalBytes = totalBytes;
    std::string joined;
    for (const auto& s : sigs) joined += s + "|";
    out.acpiTableDirHash = Hash16(joined);
}

// 3. CPU Micro-Architecture & L1/L2/L3 Cache Exact __cpuidex Descriptor
void CollectCpuMicroArch(AntiSpooferReport& out) {
    std::ostringstream oss;
    int r[4] = {};
    __cpuid(r, 0);
    oss << std::hex << r[0] << ":" << r[1] << ":" << r[2] << ":" << r[3] << "|";
    __cpuid(r, 1);
    oss << r[0] << ":" << (r[1] & 0x00FFFFFF) << ":" << r[2] << ":" << r[3] << "|";
    __cpuidex(r, 7, 0);
    oss << r[1] << ":" << r[2] << ":" << r[3] << "|";
    __cpuid(r, 0x80000001);
    oss << r[2] << ":" << r[3] << "|";
    __cpuid(r, 0x80000008);
    oss << r[0] << ":" << r[2] << "|";
    // Cache descriptor levels (Intel leaf 4 / AMD leaf 0x8000001D)
    for (int leaf : { 4, static_cast<int>(0x8000001D) }) {
        for (int sub = 0; sub < 8; ++sub) {
            __cpuidex(r, leaf, sub);
            if ((r[0] & 0x1F) == 0) break;
            oss << leaf << "." << sub << "=" << (r[0] & 0xFF) << ":" << r[1] << ":" << r[2] << "|";
        }
    }
    out.cpuMicroArchHash = Hash16(oss.str());
}

// 4. Full HID Peripheral Fleet (Mouse + Keyboard + Headset + RGB + Gamepad VID/PID/Rev/Usage)
void CollectHidFleet(AntiSpooferReport& out) {
    UINT n = 0;
    if (GetRawInputDeviceList(nullptr, &n, sizeof(RAWINPUTDEVICELIST)) != 0 || n == 0 || n > 512) return;
    std::vector<RAWINPUTDEVICELIST> list(n);
    if (GetRawInputDeviceList(list.data(), &n, sizeof(RAWINPUTDEVICELIST)) == static_cast<UINT>(-1)) return;

    std::vector<std::string> fleet;
    for (const auto& item : list) {
        RID_DEVICE_INFO info{};
        info.cbSize = sizeof(info);
        UINT cb = sizeof(info);
        if (GetRawInputDeviceInfoW(item.hDevice, RIDI_DEVICEINFO, &info, &cb) == static_cast<UINT>(-1)) continue;
        std::ostringstream row;
        row << std::hex;
        if (info.dwType == RIM_TYPEHID) {
            row << "HID:" << info.hid.dwVendorId << ":" << info.hid.dwProductId
                << ":" << info.hid.dwVersionNumber << ":" << info.hid.usUsagePage << ":" << info.hid.usUsage;
        } else if (info.dwType == RIM_TYPEMOUSE) {
            row << "MOU:" << info.mouse.dwId << ":" << info.mouse.dwNumberOfButtons << ":" << info.mouse.dwSampleRate;
        } else if (info.dwType == RIM_TYPEKEYBOARD) {
            row << "KBD:" << info.keyboard.dwType << ":" << info.keyboard.dwSubType << ":" << info.keyboard.dwNumberOfKeysTotal;
        }
        std::string s = row.str();
        if (!s.empty()) fleet.push_back(s);
    }
    std::sort(fleet.begin(), fleet.end());
    fleet.erase(std::unique(fleet.begin(), fleet.end()), fleet.end());
    out.hidFleetCount = static_cast<int>(fleet.size());
    std::string joined;
    for (const auto& f : fleet) joined += f + "|";
    out.hidFleetHash = Hash16(joined);
}

// 5. CoreAudio Active + Unplugged Hardware Endpoint Fossil Tree
void CollectAudioHardwareFossils(AntiSpooferReport& out) {
    HRESULT hrCom = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    bool needUninit = (hrCom == S_OK || hrCom == S_FALSE);

    IMMDeviceEnumerator* pEnum = nullptr;
    std::vector<std::string> eps;
    if (SUCCEEDED(CoCreateInstance(__uuidof(MMDeviceEnumerator), nullptr, CLSCTX_ALL,
                                   __uuidof(IMMDeviceEnumerator), reinterpret_cast<void**>(&pEnum))) && pEnum) {
        IMMDeviceCollection* pCol = nullptr;
        if (SUCCEEDED(pEnum->EnumAudioEndpoints(eAll, DEVICE_STATE_ACTIVE | DEVICE_STATE_UNPLUGGED, &pCol)) && pCol) {
            UINT cnt = 0;
            pCol->GetCount(&cnt);
            for (UINT i = 0; i < cnt && i < 64; ++i) {
                IMMDevice* pDev = nullptr;
                if (SUCCEEDED(pCol->Item(i, &pDev)) && pDev) {
                    IPropertyStore* pStore = nullptr;
                    if (SUCCEEDED(pDev->OpenPropertyStore(STGM_READ, &pStore)) && pStore) {
                        PROPVARIANT pv;
                        PropVariantInit(&pv);
                        if (SUCCEEDED(pStore->GetValue(PKEY_Device_FriendlyName, &pv)) && pv.vt == VT_LPWSTR && pv.pwszVal) {
                            eps.push_back(WideToUtf8Id(pv.pwszVal));
                        }
                        PropVariantClear(&pv);
                        pStore->Release();
                    }
                    pDev->Release();
                }
            }
            pCol->Release();
        }
        pEnum->Release();
    }
    if (needUninit) CoUninitialize();

    std::sort(eps.begin(), eps.end());
    eps.erase(std::unique(eps.begin(), eps.end()), eps.end());
    out.audioHwEndpointCount = static_cast<int>(eps.size());
    std::string joined;
    for (const auto& e : eps) joined += e + "|";
    out.audioHardwareHash = Hash16(joined);
}

// 6. Physical Display Dimensions (mm) & Scaling Geometry
void CollectDisplayPhysical(AntiSpooferReport& out) {
    HDC hdc = GetDC(nullptr);
    std::ostringstream oss;
    if (hdc) {
        int hMm = GetDeviceCaps(hdc, HORZSIZE);
        int vMm = GetDeviceCaps(hdc, VERTSIZE);
        int hPx = GetDeviceCaps(hdc, DESKTOPHORZRES);
        int vPx = GetDeviceCaps(hdc, DESKTOPVERTRES);
        int bpp = GetDeviceCaps(hdc, BITSPIXEL);
        int hz  = GetDeviceCaps(hdc, VREFRESH);
        oss << hMm << "x" << vMm << "mm|" << hPx << "x" << vPx << "@" << hz << ":" << bpp << "|MON=" << GetSystemMetrics(SM_CMONITORS);
        ReleaseDC(nullptr, hdc);
    }
    for (const auto& ed : out.edidAnchors) {
        oss << "|" << ed.modelName << ":" << ed.mfgYear << ":" << ed.mfgWeek;
    }
    out.displayPhysicalHash = Hash16(oss.str());
}

// 7. Physical RAM KB + Logical Volume Geometry & NTFS Serials
void CollectRamAndVolumeLayout(AntiSpooferReport& out) {
    ULONGLONG ramKb = 0;
    if (GetPhysicallyInstalledSystemMemory(&ramKb)) {
        out.installedRamMb = ramKb / 1024ULL;
    } else {
        MEMORYSTATUSEX ms{};
        ms.dwLength = sizeof(ms);
        if (GlobalMemoryStatusEx(&ms)) out.installedRamMb = ms.ullTotalPhys / (1024ULL * 1024ULL);
    }

    wchar_t drives[256] = {};
    DWORD len = GetLogicalDriveStringsW(255, drives);
    std::ostringstream oss;
    uint64_t totalGb = 0;
    for (const wchar_t* p = drives; p < drives + len && *p; p += wcslen(p) + 1) {
        if (GetDriveTypeW(p) != DRIVE_FIXED) continue;
        ULARGE_INTEGER totalBytes{};
        DWORD volSer = 0;
        wchar_t fsName[32] = {};
        GetDiskFreeSpaceExW(p, nullptr, &totalBytes, nullptr);
        GetVolumeInformationW(p, nullptr, 0, &volSer, nullptr, nullptr, fsName, 32);
        uint64_t gb = totalBytes.QuadPart / (1024ULL * 1024ULL * 1024ULL);
        totalGb += gb;
        oss << WideToUtf8Id(p) << ":" << gb << "GB:" << std::hex << volSer << std::dec << ":" << WideToUtf8Id(fsName) << "|";
    }
    out.totalLogicalDiskGb = totalGb;
    out.volumeLayoutHash = Hash16(oss.str());
}

// 8. Installed Font Count + Locale/Keyboard/Timezone Continuity Fingerprint (soft continuity anchor)
void CollectLocaleAndFonts(AntiSpooferReport& out) {
    HKEY hk = nullptr;
    DWORD fontCount = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Fonts", 0, KEY_READ, &hk) == ERROR_SUCCESS) {
        RegQueryInfoKeyW(hk, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &fontCount, nullptr, nullptr, nullptr, nullptr);
        RegCloseKey(hk);
    }
    out.installedFontCount = static_cast<int>(fontCount);

    TIME_ZONE_INFORMATION tzi{};
    GetTimeZoneInformation(&tzi);
    HKL layouts[16] = {};
    int nLayouts = GetKeyboardLayoutList(16, layouts);
    LANGID lang = GetUserDefaultUILanguage();

    std::ostringstream oss;
    oss << "FONTS=" << (fontCount / 10) * 10 // quantized to 10s so adding 1 font doesn't break continuity
        << "|TZ=" << tzi.Bias
        << "|LANG=" << std::hex << lang;
    for (int i = 0; i < nLayouts && i < 8; ++i) {
        oss << "|KL=" << reinterpret_cast<uintptr_t>(layouts[i]);
    }
    out.osLocaleFontHash = Hash16(oss.str());
}

// 9. Build Per-Device Unique Reputation Tokens for Global Device Ledger
void BuildDeviceLedgerTokens(AntiSpooferReport& out, const std::vector<DeviceNode>& devices) {
    out.uniqueDeviceLedgerTokens.clear();
    auto pushTok = [&](const std::string& cls, bool codeCap, const std::string& rawVal) {
        if (rawVal.empty() || rawVal == "none") return;
        std::string h = Sha256HexStr("KRY_DEV_LEDGER_V4|" + cls + "|" + rawVal).substr(0, 12);
        std::string tok = cls + ":" + (codeCap ? "1" : "0") + ":" + h;
        if (std::find(out.uniqueDeviceLedgerTokens.begin(), out.uniqueDeviceLedgerTokens.end(), tok) == out.uniqueDeviceLedgerTokens.end()) {
            out.uniqueDeviceLedgerTokens.push_back(std::move(tok));
        }
    };

    pushTok("TPM_EK",    true,  out.tpmEkAnchorSha256);
    pushTok("GPU_SIL",   true,  out.gpuAnchorHex + "|" + out.gpuVbiosString + "|" + out.gpuEuSkewHash);
    pushTok("PCIE_TOPO", true,  out.pcieTopoHash);
    pushTok("ACPI_DIR",  true,  out.acpiTableDirHash);
    pushTok("PUF_4CRYS", true,  out.siliconPuf4CrystalHash);
    pushTok("CPU_MICRO", true,  out.cpuMicroArchHash + "|" + out.cpuTopologyHash);
    pushTok("HID_FLEET", true,  out.hidFleetHash);
    pushTok("AUD_HW",    false, out.audioHardwareHash);
    for (const auto& d : out.drives) {
        if (!d.ioctlSerial.empty()) pushTok("NVME_DISK", true, d.ioctlSerial + "|" + out.nvmeGeomHash);
    }
    for (const auto& n : out.nics) {
        std::string pm = n.permanentMac.empty() ? n.currentMac : n.permanentMac;
        if (!pm.empty()) pushTok("NIC_PERM", true, pm);
    }
    for (const auto& e : out.edidAnchors) {
        if (!e.rawEdidSha256.empty()) pushTok("MON_EDID", false, e.rawEdidSha256);
    }
    // Also tag any code-capable / anomalous PnP device from DeviceNode graph (FPGA / DMA / USB-HID / Capture)
    int extraCodeCap = 0;
    for (const auto& dn : devices) {
        if (dn.codeCapable && !dn.hardwareId.empty() && extraCodeCap < 6) {
            if (dn.anomalous || dn.deviceTrustScore < 85) {
                pushTok("DEV_" + dn.category, true, dn.hardwareId);
                extraCodeCap++;
            }
        }
    }
}

} // namespace

void CollectDeepIdentityTelemetry(AntiSpooferReport& out,
                                  const AttestationStatus& att,
                                  const std::vector<DeviceNode>& devices) {
    (void)att;
    CollectPcieTopology(out);
    CollectAcpiTableDirectory(out);
    CollectCpuMicroArch(out);
    CollectHidFleet(out);
    CollectAudioHardwareFossils(out);
    CollectDisplayPhysical(out);
    CollectRamAndVolumeLayout(out);
    CollectLocaleAndFonts(out);
    BuildDeviceLedgerTokens(out, devices);
}

} // namespace kry
