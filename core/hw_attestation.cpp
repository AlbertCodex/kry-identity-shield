#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "hw_attestation.hpp"
#include "hv_detector.hpp"
#include <Windows.h>
#include <tbs.h>
#include <SetupAPI.h>
#include <devguid.h>
#include <cfgmgr32.h>
#include <WbemIdl.h>
#include <comdef.h>
#include <intrin.h>
#include <algorithm>
#include <cctype>
#include <cstring>
#include <iomanip>
#include <numeric>
#include <random>
#include <sstream>

namespace kry {

static std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int sz = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    if (sz <= 0) return {};
    std::string out(sz, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), out.data(), sz, nullptr, nullptr);
    return out;
}

static std::string ToLowerAscii(std::string s) {
    for (char& c : s) c = (char)std::tolower((unsigned char)c);
    return s;
}

static bool ReadRegDword(HKEY root, const wchar_t* subkey, const wchar_t* value, DWORD& out) {
    HKEY hk = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ, &hk) != ERROR_SUCCESS) return false;
    DWORD type = 0, sz = sizeof(out);
    LONG rc = RegQueryValueExW(hk, value, nullptr, &type, reinterpret_cast<LPBYTE>(&out), &sz);
    RegCloseKey(hk);
    return rc == ERROR_SUCCESS && type == REG_DWORD;
}

static bool IsPlaceholderSerial(const std::string& raw) {
    std::string s = ToLowerAscii(raw);
    if (s.empty() || s.size() < 3) return true;
    if (s.find("to be filled") != std::string::npos ||
        s.find("default string") != std::string::npos ||
        s.find("system serial") != std::string::npos ||
        s.find("not specified") != std::string::npos ||
        s == "none" || s == "n/a" || s == "oem" ||
        s == "123456789" || s == "0123456789") {
        return true;
    }
    bool allSame = true;
    for (size_t i = 1; i < s.size(); i++) {
        if (s[i] != s[0]) { allSame = false; break; }
    }
    return allSame;
}

static std::string GetSmbiosString(const uint8_t* structStart, const uint8_t* tableEnd, uint8_t structLen, uint8_t strIndex) {
    if (strIndex == 0) return {};
    const uint8_t* p = structStart + structLen;
    uint8_t cur = 1;
    while (p < tableEnd) {
        if (*p == 0) {
            if (p + 1 < tableEnd && p[1] == 0) break;
            p++;
            cur++;
            continue;
        }
        const char* s = reinterpret_cast<const char*>(p);
        size_t maxLen = static_cast<size_t>(tableEnd - p);
        size_t len = strnlen(s, maxLen);
        if (cur == strIndex) return std::string(s, len);
        p += len + 1;
        cur++;
    }
    return {};
}

static void InspectSmbios(FirmwareAuditInfo& fw) {
    UINT sz = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
    if (sz < 16 || sz > 256 * 1024) return;
    std::vector<uint8_t> buf(sz);
    if (GetSystemFirmwareTable('RSMB', 0, buf.data(), sz) != sz) return;

    // RawSMBIOSData header: Used20CallingMethod(1), Major(1), Minor(1), DmiRev(1), Length(4)
    uint32_t dataLen = *reinterpret_cast<const uint32_t*>(buf.data() + 4);
    if (8 + dataLen > sz) dataLen = sz - 8;
    const uint8_t* p = buf.data() + 8;
    const uint8_t* end = p + dataLen;
    fw.smbiosReadable = true;

    while (p + 4 <= end) {
        uint8_t type = p[0];
        uint8_t len  = p[1];
        if (len < 4 || p + len > end) break;

        if (type == 1 && len >= 25) {
            fw.sysVendor  = GetSmbiosString(p, end, len, p[4]);
            fw.sysProduct = GetSmbiosString(p, end, len, p[5]);
            fw.sysSerial  = GetSmbiosString(p, end, len, p[7]);

            const uint8_t* u = p + 8;
            bool allZero = true, allFF = true;
            for (int i = 0; i < 16; i++) {
                if (u[i] != 0x00) allZero = false;
                if (u[i] != 0xFF) allFF = false;
            }
            if (allZero || allFF) {
                fw.smbiosClean = false;
                fw.smbiosAnomalies.push_back("SMBIOS System UUID is all-zero or all-FF");
            }
            std::ostringstream oss;
            oss << std::hex << std::setfill('0');
            uint32_t d1 = *reinterpret_cast<const uint32_t*>(u);
            uint16_t d2 = *reinterpret_cast<const uint16_t*>(u + 4);
            uint16_t d3 = *reinterpret_cast<const uint16_t*>(u + 6);
            oss << std::setw(8) << d1 << "-" << std::setw(4) << d2 << "-" << std::setw(4) << d3 << "-";
            for (int i = 8; i < 10; i++) oss << std::setw(2) << (unsigned)u[i];
            oss << "-";
            for (int i = 10; i < 16; i++) oss << std::setw(2) << (unsigned)u[i];
            fw.sysUuid = oss.str();

            if (IsPlaceholderSerial(fw.sysSerial)) {
                if (fw.sysSerial != "Default string" && fw.sysSerial != "Default String") {
                    fw.smbiosClean = false;
                }
                fw.smbiosAnomalies.push_back("SMBIOS System Serial placeholder (" + fw.sysSerial + ")");
            }
        } else if (type == 2 && len >= 8) {
            fw.boardVendor  = GetSmbiosString(p, end, len, p[4]);
            fw.boardProduct = GetSmbiosString(p, end, len, p[5]);
            fw.boardSerial  = GetSmbiosString(p, end, len, p[7]);
            if (IsPlaceholderSerial(fw.boardSerial)) {
                if (fw.boardSerial != "Default string" && fw.boardSerial != "Default String") {
                    fw.smbiosClean = false;
                }
                fw.smbiosAnomalies.push_back("SMBIOS Baseboard Serial placeholder (" + fw.boardSerial + ")");
            }
        }

        // Skip to end of string-set (\0\0)
        const uint8_t* s = p + len;
        while (s + 1 < end && !(s[0] == 0 && s[1] == 0)) s++;
        if (s + 2 > end) break;
        p = s + 2;
        if (type == 127) break;
    }
}

static void InspectAcpiTables(FirmwareAuditInfo& fw) {
    UINT sz = EnumSystemFirmwareTables('ACPI', nullptr, 0);
    if (sz == 0 || sz > 64 * 1024) return;
    std::vector<uint8_t> ids(sz);
    if (EnumSystemFirmwareTables('ACPI', ids.data(), sz) != sz) return;

    fw.acpiTableCount = static_cast<int>(sz / 4);
    for (UINT off = 0; off + 4 <= sz; off += 4) {
        char sig[5]{};
        std::memcpy(sig, ids.data() + off, 4);
        std::string s(sig);
        if (s == "IVRS" || s == "DMAR") {
            fw.acpiIommuTableFound = true;
            fw.acpiIommuSig = s;
            uint32_t tblId = *reinterpret_cast<const uint32_t*>(ids.data() + off);
            UINT tsz = GetSystemFirmwareTable('ACPI', tblId, nullptr, 0);
            if (tsz >= 36 && tsz < 1024 * 1024) {
                std::vector<uint8_t> tb(tsz);
                if (GetSystemFirmwareTable('ACPI', tblId, tb.data(), tsz) == tsz) {
                    char oem[7]{};
                    std::memcpy(oem, tb.data() + 10, 6);
                    fw.acpiIommuOem = oem;
                }
            }
        } else if (s == "TPM2") {
            fw.acpiTpm2TableFound = true;
        }
    }
}

static void ParseTcg2EventLogRecords(const std::vector<BYTE>& buf, AttestationStatus& st) {
    // Verify TCG 2.0 Spec ID Event03 inside first 256 bytes
    static const char kSpecId03[] = "Spec ID Event03";
    auto it = std::search(buf.begin(), buf.begin() + std::min<size_t>(buf.size(), 256),
                          kSpecId03, kSpecId03 + sizeof(kSpecId03) - 1);
    if (it == buf.begin() + std::min<size_t>(buf.size(), 256)) {
        st.tcg12DowngradeSeen = true;
        return;
    }

    // First record is legacy TCG_PCR_EVENT (header 32 bytes + eventSize):
    //   PCRIndex(4), EventType(4), Digest(20), EventSize(4), Event(EventSize)
    if (buf.size() < 32) return;
    uint32_t firstEvSize = *reinterpret_cast<const uint32_t*>(buf.data() + 28);
    size_t off = 32 + firstEvSize;
    if (off > buf.size()) return;

    // Parse TCG_PCR_EVENT2 records:
    //   PCRIndex(4), EventType(4), Digests.Count(4), [AlgId(2) + Digest(N)] * Count, EventSize(4), Event(EventSize)
    auto digestLenForAlg = [](uint16_t alg) -> uint32_t {
        switch (alg) {
            case 0x0004: return 20; // SHA-1
            case 0x000B: return 32; // SHA-256
            case 0x000C: return 48; // SHA-384
            case 0x000D: return 64; // SHA-512
            default: return 0;
        }
    };

    while (off + 12 <= buf.size()) {
        uint32_t pcrIdx = *reinterpret_cast<const uint32_t*>(buf.data() + off);
        uint32_t evType = *reinterpret_cast<const uint32_t*>(buf.data() + off + 4);
        uint32_t cnt    = *reinterpret_cast<const uint32_t*>(buf.data() + off + 8);
        if (cnt == 0 || cnt > 8) break;
        size_t cur = off + 12;

        bool validDigests = true;
        for (uint32_t d = 0; d < cnt; d++) {
            if (cur + 2 > buf.size()) { validDigests = false; break; }
            uint16_t alg = *reinterpret_cast<const uint16_t*>(buf.data() + cur);
            cur += 2;
            uint32_t dlen = digestLenForAlg(alg);
            if (dlen == 0 || cur + dlen > buf.size()) { validDigests = false; break; }
            cur += dlen;
        }
        if (!validDigests || cur + 4 > buf.size()) break;
        uint32_t evSize = *reinterpret_cast<const uint32_t*>(buf.data() + cur);
        cur += 4;
        if (cur + evSize > buf.size()) break;

        st.fw.tcgEventsParsed++;
        if (pcrIdx == 4 && evType == 0x80000003u /* EV_EFI_BOOT_SERVICES_APPLICATION */) {
            st.fw.tcgPcr4BootApps++;
        }
        if (pcrIdx == 7 && (evType == 0x80000001u || evType == 0x800000E0u)) {
            st.fw.tcgPcr7SecureBoot++;
        }

        off = cur + evSize;
    }
}

static void InspectTpmAndTcgLog(AttestationStatus& st) {
    TPM_DEVICE_INFO info{};
    if (Tbsi_GetDeviceInfo(sizeof(info), &info) == TBS_SUCCESS) {
        st.tpmPresent = true;
        st.tpmSpecMajor = info.tpmVersion;
        st.tpmReady = (info.tpmVersion == TPM_VERSION_20);
        if (info.tpmVersion == TPM_VERSION_12) {
            st.tcg12DowngradeSeen = true;
        }
    }

    TBS_CONTEXT_PARAMS2 params{};
    params.version = TBS_CONTEXT_VERSION_TWO;
    params.includeTpm20 = 1;
    params.includeTpm12 = 1;
    TBS_HCONTEXT hCtx = nullptr;
    if (Tbsi_Context_Create(reinterpret_cast<PCTBS_CONTEXT_PARAMS>(&params), &hCtx) == TBS_SUCCESS && hCtx) {
        UINT32 logSize = 0;
        TBS_RESULT r = Tbsi_Get_TCG_Log(hCtx, nullptr, &logSize);
        if ((r == TBS_SUCCESS || r == static_cast<TBS_RESULT>(0x80284005u)) && logSize > 0 && logSize < 4 * 1024 * 1024) {
            std::vector<BYTE> buf(logSize);
            if (Tbsi_Get_TCG_Log(hCtx, buf.data(), &logSize) == TBS_SUCCESS) {
                st.tcg2LogReadable = true;
                st.tcgLogBytes = logSize;
                ParseTcg2EventLogRecords(buf, st);
            }
        }
        Tbsip_Context_Close(hCtx);
    }
}

static double MeasurePointerChaseCycles(size_t bytes, uint32_t steps) {
    constexpr size_t CACHE_LINE = 64;
    size_t nodes = bytes / CACHE_LINE;
    if (nodes < 64) nodes = 64;
    std::vector<uint32_t> buf(nodes * (CACHE_LINE / sizeof(uint32_t)), 0);

    std::vector<uint32_t> perm(nodes);
    std::iota(perm.begin(), perm.end(), 0);
    std::mt19937 rng(0x1337BEEFu ^ static_cast<uint32_t>(bytes));
    std::shuffle(perm.begin(), perm.end(), rng);

    for (size_t i = 0; i < nodes; i++) {
        uint32_t cur  = perm[i];
        uint32_t next = perm[(i + 1) % nodes];
        buf[cur * (CACHE_LINE / sizeof(uint32_t))] = next * (CACHE_LINE / sizeof(uint32_t));
    }

    volatile uint32_t idx = 0;
    for (uint32_t w = 0; w < 2000; w++) idx = buf[idx];

    unsigned int aux = 0;
    uint64_t t0 = __rdtscp(&aux);
    for (uint32_t s = 0; s < steps; s++) {
        idx = buf[idx];
    }
    uint64_t t1 = __rdtscp(&aux);
    (void)idx;
    return static_cast<double>(t1 - t0) / static_cast<double>(steps);
}

static void InspectMemoryLatencyProfile(FirmwareAuditInfo& fw) {
    DWORD_PTR oldAff = SetThreadAffinityMask(GetCurrentThread(), 1);
    fw.l1Cycles   = MeasurePointerChaseCycles(16 * 1024, 150000);       // 16 KB (L1d)
    fw.l2Cycles   = MeasurePointerChaseCycles(256 * 1024, 120000);      // 256 KB (L2)
    fw.l3Cycles   = MeasurePointerChaseCycles(8 * 1024 * 1024, 80000);  // 8 MB (L3)
    fw.dramCycles = MeasurePointerChaseCycles(48 * 1024 * 1024, 60000); // 48 MB (DRAM)
    if (oldAff) SetThreadAffinityMask(GetCurrentThread(), oldAff);

    // Sanity hierarchy: L1 ~ 3-8 cyc, DRAM noticeably higher than L1/L2 and < 1500 cyc
    fw.latencyBareMetalOk = (fw.l1Cycles > 1.0 && fw.l1Cycles < 20.0 &&
                             fw.dramCycles > fw.l1Cycles * 2.5 && fw.dramCycles < 1500.0);
}

static void InspectWmiDeviceGuard(AttestationStatus& st) {
    HRESULT hrCo = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    bool didInit = SUCCEEDED(hrCo);

    IWbemLocator* pLoc = nullptr;
    IWbemServices* pSvc = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
                                   IID_IWbemLocator, reinterpret_cast<void**>(&pLoc))) && pLoc) {
        if (SUCCEEDED(pLoc->ConnectServer(_bstr_t(L"ROOT\\Microsoft\\Windows\\DeviceGuard"),
                                          nullptr, nullptr, nullptr, 0, nullptr, nullptr, &pSvc)) && pSvc) {
            CoSetProxyBlanket(pSvc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
                              RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
            IEnumWbemClassObject* pEnum = nullptr;
            if (SUCCEEDED(pSvc->ExecQuery(_bstr_t(L"WQL"), _bstr_t(L"SELECT * FROM Win32_DeviceGuard"),
                                          WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &pEnum)) && pEnum) {
                IWbemClassObject* pObj = nullptr;
                ULONG uRet = 0;
                if (SUCCEEDED(pEnum->Next(WBEM_INFINITE, 1, &pObj, &uRet)) && uRet > 0 && pObj) {
                    VARIANT v{};
                    if (SUCCEEDED(pObj->Get(L"VirtualizationBasedSecurityStatus", 0, &v, nullptr, nullptr))) {
                        if (v.vt == VT_I4 || v.vt == VT_UI4) st.vbsStatus = v.ulVal;
                        VariantClear(&v);
                    }
                    if (SUCCEEDED(pObj->Get(L"SecurityServicesRunning", 0, &v, nullptr, nullptr))) {
                        if ((v.vt & VT_ARRAY) && v.parray) {
                            LONG lb = 0, ub = -1;
                            SafeArrayGetLBound(v.parray, 1, &lb);
                            SafeArrayGetUBound(v.parray, 1, &ub);
                            for (LONG i = lb; i <= ub; i++) {
                                LONG val = 0;
                                SafeArrayGetElement(v.parray, &i, &val);
                                if (val == 2) st.hvciRunning = true;
                            }
                        }
                        VariantClear(&v);
                    }
                    if (SUCCEEDED(pObj->Get(L"SecurityFeaturesEnabled", 0, &v, nullptr, nullptr))) {
                        if ((v.vt & VT_ARRAY) && v.parray) {
                            LONG lb = 0, ub = -1;
                            SafeArrayGetLBound(v.parray, 1, &lb);
                            SafeArrayGetUBound(v.parray, 1, &ub);
                            for (LONG i = lb; i <= ub; i++) {
                                LONG val = 0;
                                SafeArrayGetElement(v.parray, &i, &val);
                                if (val == 2) st.iommuDmaProt = true;
                            }
                        }
                        VariantClear(&v);
                    }
                    pObj->Release();
                }
                pEnum->Release();
            }
            pSvc->Release();
        }
        pLoc->Release();
    }

    if (didInit) CoUninitialize();
}

AttestationStatus CollectPlatformAttestation() {
    AttestationStatus st{};

    FIRMWARE_TYPE ft = FirmwareTypeUnknown;
    if (GetFirmwareType(&ft)) {
        st.uefiMode = (ft == FirmwareTypeUefi);
    }

    DWORD sb = 0;
    if (ReadRegDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State",
                     L"UEFISecureBootEnabled", sb)) {
        st.secureBootOn = (sb != 0);
    }

    InspectTpmAndTcgLog(st);
    InspectSmbios(st.fw);
    InspectAcpiTables(st.fw);
    InspectWmiDeviceGuard(st);
    st.hv = RunHypervisorAudit(st.hvciRunning || st.vbsStatus == 2);
    InspectMemoryLatencyProfile(st.fw);

    LARGE_INTEGER freq{}, q0{}, q1{}, q2{};
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&q0);
    uint64_t t0 = __rdtsc();
    Sleep(35);
    QueryPerformanceCounter(&q1);
    uint64_t t1 = __rdtsc();
    Sleep(35);
    QueryPerformanceCounter(&q2);
    uint64_t t2 = __rdtsc();

    double dt1 = static_cast<double>(q1.QuadPart - q0.QuadPart) / static_cast<double>(freq.QuadPart);
    double dt2 = static_cast<double>(q2.QuadPart - q1.QuadPart) / static_cast<double>(freq.QuadPart);
    if (dt1 > 0.001 && dt2 > 0.001) {
        double r1 = static_cast<double>(t1 - t0) / dt1;
        double r2 = static_cast<double>(t2 - t1) / dt2;
        double drift = (r1 > 0.0) ? (std::abs(r2 - r1) / r1 * 100.0) : 100.0;
        st.tscQpcDriftPct = drift;
        st.crossClockOk = (drift < 8.0);
    }

    st.bootTimeSec = GetTickCount64() / 1000ULL;
    return st;
}

static std::string GetDevPropStr(HDEVINFO hDev, SP_DEVINFO_DATA* dev, DWORD prop) {
    wchar_t buf[512]{};
    if (SetupDiGetDeviceRegistryPropertyW(hDev, dev, prop, nullptr,
                                        reinterpret_cast<PBYTE>(buf), sizeof(buf) - 2, nullptr)) {
        return WideToUtf8(buf);
    }
    return {};
}

static void EnumDevClass(const char* category, const wchar_t* enumerator, const GUID* guid,
                         DWORD flags, std::vector<DeviceNode>& out) {
    HDEVINFO hDev = SetupDiGetClassDevsW(guid, enumerator, nullptr, flags);
    if (hDev == INVALID_HANDLE_VALUE) return;

    SP_DEVINFO_DATA dev{};
    dev.cbSize = sizeof(dev);
    for (DWORD i = 0; SetupDiEnumDeviceInfo(hDev, i, &dev); i++) {
        DeviceNode node{};
        node.category = category;
        node.name = GetDevPropStr(hDev, &dev, SPDRP_FRIENDLYNAME);
        if (node.name.empty()) node.name = GetDevPropStr(hDev, &dev, SPDRP_DEVICEDESC);
        node.hardwareId = GetDevPropStr(hDev, &dev, SPDRP_HARDWAREID);
        node.driverName = GetDevPropStr(hDev, &dev, SPDRP_SERVICE);

        ULONG status = 0, problem = 0;
        if (CM_Get_DevNode_Status(&status, &problem, dev.DevInst, 0) == CR_SUCCESS) {
            node.pnpStatus = (problem == 0) ? "OK" : ("Problem=" + std::to_string(problem));
        } else {
            node.pnpStatus = "Unknown";
        }

        std::string hwidLow = ToLowerAscii(node.hardwareId);
        std::string nameLow = ToLowerAscii(node.name);
        std::string drvLow  = ToLowerAscii(node.driverName);

        if (std::string(category) == "PCIe" || std::string(category) == "Storage" || std::string(category) == "Network") {
            node.codeCapable = true;
        }
        node.deviceTrustScore = 100;
        node.trustReason = "Verified clean device";

        if (std::string(category) == "USB/HID") {
            if (hwidLow.find("vid_2341") != std::string::npos ||
                hwidLow.find("vid_2e8a") != std::string::npos ||
                hwidLow.find("vid_1a86") != std::string::npos ||
                hwidLow.find("vid_10c4") != std::string::npos ||
                nameLow.find("kmbox") != std::string::npos) {
                node.codeCapable = true;
                node.anomalous = true;
                node.anomalyReason = "Programmable MCU / UART-HID bridge detected";
                node.deviceTrustScore = 15;
                node.trustReason = "Arbitrary-code USB MCU / KMBox bridge (unplug/disable required)";
            } else if (nameLow.find("composite") != std::string::npos || nameLow.find("bootloader") != std::string::npos) {
                node.codeCapable = true;
                node.deviceTrustScore = 72;
                node.trustReason = "Code-capable composite USB device";
            }
        }
        if (std::string(category) == "PCIe") {
            // Match English and localized ru-RU ("bridge" / "root") PCIe host controller names
            bool isStandardBridge = (nameLow.find("bridge") != std::string::npos ||
                                     nameLow.find("\xD0\xBC\xD0\xBE\xD1\x81\xD1\x82") != std::string::npos ||
                                     nameLow.find("smbus") != std::string::npos ||
                                     nameLow.find("root port") != std::string::npos ||
                                     nameLow.find("\xD0\xBA\xD0\xBE\xD1\x80\xD0\xBD\xD0\xB5\xD0\xB2\xD0\xBE\xD0\xB9") != std::string::npos ||
                                     hwidLow.find("ven_1022") != std::string::npos ||
                                     hwidLow.find("ven_8086") != std::string::npos);
            if (problem != 0 && (hwidLow.find("ven_10ee") != std::string::npos || drvLow.empty())) {
                node.anomalous = true;
                node.anomalyReason = "Unbound or problem PCIe endpoint (possible DMA/unverified FPGA)";
                node.deviceTrustScore = 20;
                node.trustReason = "Problem/unbound DMA-capable PCIe device (disable in BIOS/Device Manager)";
            } else if (hwidLow.find("ven_10ee") != std::string::npos && nameLow.find("ethernet") == std::string::npos) {
                node.anomalous = true;
                node.anomalyReason = "Xilinx FPGA PCIe vendor ID present";
                node.deviceTrustScore = 15;
                node.trustReason = "Programmable FPGA PCIe card (arbitrary DMA firmware)";
            } else if (drvLow.empty() && !isStandardBridge) {
                node.deviceTrustScore = 62;
                node.trustReason = "Unbound custom PCIe endpoint (no kernel driver)";
            }
        }
        if (std::string(category) == "Network") {
            if (nameLow.find("tap") != std::string::npos || nameLow.find("wintun") != std::string::npos ||
                nameLow.find("wireguard") != std::string::npos || nameLow.find("openvpn") != std::string::npos ||
                nameLow.find("vpn") != std::string::npos) {
                node.deviceTrustScore = 60;
                node.trustReason = "Virtual tunnel NIC adapter (disable VPN for clean queue)";
            }
        }

        out.push_back(std::move(node));
    }
    SetupDiDestroyDeviceInfoList(hDev);
}

std::vector<DeviceNode> CollectHardwareTopologyGraph() {
    std::vector<DeviceNode> nodes;
    EnumDevClass("PCIe",    L"PCI", nullptr, DIGCF_ALLCLASSES | DIGCF_PRESENT, nodes);
    EnumDevClass("USB/HID", nullptr, &GUID_DEVCLASS_MOUSE, DIGCF_PRESENT, nodes);
    EnumDevClass("USB/HID", L"USB", nullptr, DIGCF_ALLCLASSES | DIGCF_PRESENT, nodes);
    EnumDevClass("Storage", nullptr, &GUID_DEVCLASS_DISKDRIVE, DIGCF_PRESENT, nodes);
    EnumDevClass("Network", nullptr, &GUID_DEVCLASS_NET, DIGCF_PRESENT, nodes);

    // Count DISTINCT physical mouse VID:PID devices (a single composite gaming mouse/keyboard often exposes
    // multiple MI_xx&Colxx mouhid collections under the exact same VID_xxxx&PID_xxxx -> Zero-FP Trust=100!).
    std::vector<std::string> distinctMouseVidPids;
    auto extractVidPid = [](const std::string& hwid) -> std::string {
        std::string lo = ToLowerAscii(hwid);
        auto vp = lo.find("vid_");
        auto pp = lo.find("pid_");
        if (vp != std::string::npos && pp != std::string::npos && vp + 8 <= lo.size() && pp + 8 <= lo.size()) {
            return lo.substr(vp, 8) + "&" + lo.substr(pp, 8);
        }
        return lo;
    };
    for (const auto& n : nodes) {
        if (n.category == "USB/HID" && ToLowerAscii(n.driverName).find("mouhid") != std::string::npos) {
            std::string vp = extractVidPid(n.hardwareId);
            if (!vp.empty() && std::find(distinctMouseVidPids.begin(), distinctMouseVidPids.end(), vp) == distinctMouseVidPids.end()) {
                distinctMouseVidPids.push_back(vp);
            }
        }
    }
    int activeMice = static_cast<int>(distinctMouseVidPids.size());
    if (activeMice > 1) {
        for (auto& n : nodes) {
            if (n.category == "USB/HID" && ToLowerAscii(n.driverName).find("mouhid") != std::string::npos && !n.anomalous) {
                n.anomalous = true;
                n.anomalyReason = "Multiple distinct physical HID mice attached (" + std::to_string(activeMice) + ")";
                n.deviceTrustScore = (activeMice > 2) ? 45 : 75;
                n.trustReason = "Secondary physical HID mouse controller";
                break;
            }
        }
    }
    return nodes;
}

} // namespace kry
