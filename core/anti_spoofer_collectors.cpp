#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <Windows.h>
#include <winioctl.h>
#include <ntddndis.h>
#include <wbemidl.h>
#include <dxgi1_2.h>
#include <mmdeviceapi.h>
#include <wlanapi.h>
#include <tbs.h>
#include <ncrypt.h>
#include <bcrypt.h>
#include <intrin.h>

#include "anti_spoofer.hpp"
#include "silicon_anchors.hpp"
#include "trust_engine.hpp"
#include "kry_vm.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <iomanip>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include "anti_spoofer_internal.hpp"

namespace kry::as_detail {

std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int len = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (len <= 0) return {};
    std::string out(len, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), out.data(), len, nullptr, nullptr);
    return out;
}

std::string TrimCopy(std::string s) {
    auto notSpace = [](unsigned char c) { return !std::isspace(c); };
    s.erase(s.begin(), std::find_if(s.begin(), s.end(), notSpace));
    s.erase(std::find_if(s.rbegin(), s.rend(), notSpace).base(), s.end());
    return s;
}

std::string ToLowerAscii(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string CanonicalSerial(std::string s) {
    std::string out;
    for (unsigned char c : s) {
        if (std::isalnum(c)) out.push_back(static_cast<char>(std::toupper(c)));
    }
    return out;
}

uint64_t FileTimeToUnixEpoch(const FILETIME& ft) {
    ULARGE_INTEGER ui{};
    ui.LowPart = ft.dwLowDateTime;
    ui.HighPart = ft.dwHighDateTime;
    if (ui.QuadPart > 116444736000000000ULL) {
        return (ui.QuadPart - 116444736000000000ULL) / 10000000ULL;
    }
    return 0;
}

std::string ReadRegString(HKEY root, const wchar_t* subkey, const wchar_t* valueName, uint64_t* outWriteEpoch) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ, &hKey) != ERROR_SUCCESS) return {};
    wchar_t buf[512]{};
    DWORD len = sizeof(buf);
    DWORD type = 0;
    std::string res;
    if (RegQueryValueExW(hKey, valueName, nullptr, &type, reinterpret_cast<LPBYTE>(buf), &len) == ERROR_SUCCESS &&
        (type == REG_SZ || type == REG_EXPAND_SZ)) {
        res = TrimCopy(WideToUtf8(buf));
    }
    if (outWriteEpoch) {
        FILETIME ft{};
        if (RegQueryInfoKeyW(hKey, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &ft) == ERROR_SUCCESS) {
            *outWriteEpoch = FileTimeToUnixEpoch(ft);
        }
    }
    RegCloseKey(hKey);
    return res;
}

uint32_t ReadRegDword(HKEY root, const wchar_t* subkey, const wchar_t* valueName) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ, &hKey) != ERROR_SUCCESS) return 0;
    DWORD val = 0, len = sizeof(val), type = 0;
    if (RegQueryValueExW(hKey, valueName, nullptr, &type, reinterpret_cast<LPBYTE>(&val), &len) != ERROR_SUCCESS || type != REG_DWORD) {
        val = 0;
    }
    RegCloseKey(hKey);
    return val;
}

std::string Sha256Hex(const BYTE* data, size_t size) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0))) return {};
    DWORD objSz = 0, dummy = 0;
    BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objSz), sizeof(DWORD), &dummy, 0);
    std::vector<BYTE> obj(objSz);
    if (!BCRYPT_SUCCESS(BCryptCreateHash(hAlg, &hHash, obj.data(), objSz, nullptr, 0, 0))) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return {};
    }
    BCryptHashData(hHash, const_cast<PUCHAR>(data), static_cast<ULONG>(size), 0);
    BYTE digest[32]{};
    BCryptFinishHash(hHash, digest, 32, 0);
    BCryptDestroyHash(hHash);
    BCryptCloseAlgorithmProvider(hAlg, 0);

    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (BYTE b : digest) oss << std::setw(2) << static_cast<unsigned int>(b);
    return oss.str();
}

std::string BytesToHex(const BYTE* data, size_t size) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (size_t i = 0; i < size; ++i) oss << std::setw(2) << static_cast<unsigned int>(data[i]);
    return oss.str();
}

std::string FormatMacBytes(const BYTE* b, size_t n) {
    if (n < 6) return {};
    std::ostringstream oss;
    oss << std::uppercase << std::hex << std::setfill('0');
    for (size_t i = 0; i < 6; ++i) {
        if (i) oss << ":";
        oss << std::setw(2) << static_cast<unsigned int>(b[i]);
    }
    return oss.str();
}

void QueryTcgPcr1BootAnchor(AntiSpooferReport& out) {
    TBS_CONTEXT_PARAMS2 params{};
    params.version = TBS_CONTEXT_VERSION_TWO;
    params.includeTpm20 = 1;
    TBS_HCONTEXT hTbs = nullptr;
    if (Tbsi_Context_Create(reinterpret_cast<PCTBS_CONTEXT_PARAMS>(&params), &hTbs) != TBS_SUCCESS || !hTbs) return;

    UINT32 logSz = 0;
    if (Tbsi_Get_TCG_Log(hTbs, nullptr, &logSz) == TBS_SUCCESS && logSz > 64 && logSz < 2 * 1024 * 1024) {
        std::vector<BYTE> buf(logSz);
        if (Tbsi_Get_TCG_Log(hTbs, buf.data(), &logSz) == TBS_SUCCESS) {
            static const char kSpecId03[] = "Spec ID Event03";
            auto it = std::search(buf.begin(), buf.begin() + (std::min<size_t>)(buf.size(), 256),
                                  kSpecId03, kSpecId03 + sizeof(kSpecId03) - 1);
            if (it != buf.begin() + (std::min<size_t>)(buf.size(), 256) && buf.size() >= 32) {
                uint32_t firstEvSize = *reinterpret_cast<const uint32_t*>(buf.data() + 28);
                size_t off = 32 + firstEvSize;
                auto digestLen = [](uint16_t alg) -> uint32_t {
                    switch (alg) {
                        case 0x0004: return 20;
                        case 0x000B: return 32;
                        case 0x000C: return 48;
                        case 0x000D: return 64;
                        default: return 0;
                    }
                };
                std::vector<BYTE> pcr1Concat;
                std::vector<BYTE> pcr02Concat;
                std::vector<BYTE> pcr7Concat;
                while (off + 12 <= buf.size()) {
                    uint32_t pcrIdx = *reinterpret_cast<const uint32_t*>(buf.data() + off);
                    uint32_t cnt    = *reinterpret_cast<const uint32_t*>(buf.data() + off + 8);
                    if (cnt == 0 || cnt > 8) break;
                    size_t cur = off + 12;
                    bool ok = true;
                    for (uint32_t d = 0; d < cnt; ++d) {
                        if (cur + 2 > buf.size()) { ok = false; break; }
                        uint16_t alg = *reinterpret_cast<const uint16_t*>(buf.data() + cur);
                        cur += 2;
                        uint32_t dlen = digestLen(alg);
                        if (dlen == 0 || cur + dlen > buf.size()) { ok = false; break; }
                        if (alg == 0x000B) {
                            if (pcrIdx == 1) pcr1Concat.insert(pcr1Concat.end(), buf.data() + cur, buf.data() + cur + dlen);
                            else if (pcrIdx == 0 || pcrIdx == 2) pcr02Concat.insert(pcr02Concat.end(), buf.data() + cur, buf.data() + cur + dlen);
                            else if (pcrIdx == 7) pcr7Concat.insert(pcr7Concat.end(), buf.data() + cur, buf.data() + cur + dlen);
                        }
                        cur += dlen;
                    }
                    if (!ok || cur + 4 > buf.size()) break;
                    uint32_t evSize = *reinterpret_cast<const uint32_t*>(buf.data() + cur);
                    cur += 4;
                    if (cur + evSize > buf.size()) break;
                    if (pcrIdx == 1) out.tcgPcr1Events++;
                    off = cur + evSize;
                }
                if (!pcr1Concat.empty()) {
                    out.tcgPcr1BootHash = Sha256Hex(pcr1Concat.data(), pcr1Concat.size());
                }
                if (!pcr02Concat.empty()) {
                    out.tpmPcr02FirmwareHash = Sha256Hex(pcr02Concat.data(), pcr02Concat.size()).substr(0, 16);
                }
                if (!pcr7Concat.empty()) {
                    out.tpmPcr7SecBootHash = Sha256Hex(pcr7Concat.data(), pcr7Concat.size()).substr(0, 16);
                }
            }
        }
    }

    // Live hardware TPM2_PCR_Read for PCR[0, 1, 2, 7] via Tbsip_Submit_Command
    const BYTE pcrReadCmd[20] = {
        0x80, 0x01,             // TPM_ST_NO_SESSIONS
        0x00, 0x00, 0x00, 0x14, // Size = 20 bytes
        0x00, 0x00, 0x01, 0x7E, // TPM_CC_PCR_Read
        0x00, 0x00, 0x00, 0x01, // pcrSelectionIn count = 1
        0x00, 0x0B,             // TPM_ALG_SHA256
        0x03,                   // sizeofSelect = 3
        0x87, 0x00, 0x00        // PCR[0], PCR[1], PCR[2], PCR[7]
    };
    BYTE pcrResp[512]{};
    UINT32 pcrRespLen = sizeof(pcrResp);
    if (Tbsip_Submit_Command(hTbs, TBS_COMMAND_LOCALITY_ZERO, TBS_COMMAND_PRIORITY_NORMAL,
                             pcrReadCmd, sizeof(pcrReadCmd), pcrResp, &pcrRespLen) == TBS_SUCCESS &&
        pcrRespLen > 24) {
        auto rd32 = [](const BYTE* p) -> uint32_t {
            return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
        };
        auto rd16 = [](const BYTE* p) -> uint16_t {
            return static_cast<uint16_t>((uint16_t(p[0]) << 8) | uint16_t(p[1]));
        };
        if (rd32(pcrResp + 6) == 0) { // TPM_RC_SUCCESS
            size_t pos = 14; // skip header(10) + pcrUpdateCounter(4)
            if (pos + 4 <= pcrRespLen) {
                uint32_t selCnt = rd32(pcrResp + pos); pos += 4;
                for (uint32_t s = 0; s < selCnt && pos + 3 <= pcrRespLen; ++s) {
                    uint8_t szSel = pcrResp[pos + 2];
                    pos += 3 + szSel;
                }
                if (pos + 4 <= pcrRespLen) {
                    uint32_t digCnt = rd32(pcrResp + pos); pos += 4;
                    if (digCnt == 4) {
                        std::vector<BYTE> live02, live7;
                        for (uint32_t d = 0; d < 4 && pos + 2 <= pcrRespLen; ++d) {
                            uint16_t dSz = rd16(pcrResp + pos); pos += 2;
                            if (pos + dSz > pcrRespLen) break;
                            if (d == 0 || d == 2) live02.insert(live02.end(), pcrResp + pos, pcrResp + pos + dSz);
                            else if (d == 3)       live7.insert(live7.end(), pcrResp + pos, pcrResp + pos + dSz);
                            pos += dSz;
                        }
                        if (!live02.empty()) out.tpmPcr02FirmwareHash = Sha256Hex(live02.data(), live02.size()).substr(0, 16);
                        if (!live7.empty())  out.tpmPcr7SecBootHash   = Sha256Hex(live7.data(), live7.size()).substr(0, 16);
                    }
                }
            }
        }
    }
    Tbsip_Context_Close(hTbs);
}


uint64_t ReadVariantU64(const VARIANT& vt) {
    switch (vt.vt) {
        case VT_UI1: return vt.bVal;
        case VT_UI2: return vt.uiVal;
        case VT_UI4: return vt.ulVal;
        case VT_I4:  return vt.lVal >= 0 ? static_cast<uint64_t>(vt.lVal) : 0;
        case VT_UI8: return vt.ullVal;
        case VT_I8:  return vt.llVal >= 0 ? static_cast<uint64_t>(vt.llVal) : 0;
        case VT_BSTR: return vt.bstrVal ? _wcstoui64(vt.bstrVal, nullptr, 10) : 0;
        default: return 0;
    }
}

WmiHardwareInfo QueryWmiHardware() {
    WmiHardwareInfo res;
    HRESULT hrCom = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    bool shouldUninit = SUCCEEDED(hrCom);

    IWbemLocator* pLoc = nullptr;
    if (FAILED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_IWbemLocator, reinterpret_cast<void**>(&pLoc))) || !pLoc) {
        if (shouldUninit) CoUninitialize();
        return res;
    }

    auto connectNs = [&](const wchar_t* nsPath) -> IWbemServices* {
        IWbemServices* pSvc = nullptr;
        BSTR ns = SysAllocString(nsPath);
        HRESULT hr = pLoc->ConnectServer(ns, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &pSvc);
        SysFreeString(ns);
        if (FAILED(hr) || !pSvc) return nullptr;
        CoSetProxyBlanket(pSvc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
                          RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
        return pSvc;
    };

    if (IWbemServices* pCim = connectNs(L"ROOT\\CIMV2")) {
        auto runSingleProp = [&](const wchar_t* wql, const wchar_t* prop) -> std::string {
            BSTR lang = SysAllocString(L"WQL");
            BSTR q = SysAllocString(wql);
            IEnumWbemClassObject* pEnum = nullptr;
            std::string val;
            if (SUCCEEDED(pCim->ExecQuery(lang, q, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &pEnum)) && pEnum) {
                IWbemClassObject* pObj = nullptr;
                ULONG ret = 0;
                if (pEnum->Next(WBEM_INFINITE, 1, &pObj, &ret) == S_OK && ret > 0) {
                    VARIANT vt{};
                    VariantInit(&vt);
                    if (SUCCEEDED(pObj->Get(prop, 0, &vt, nullptr, nullptr)) && vt.vt == VT_BSTR && vt.bstrVal) {
                        val = TrimCopy(WideToUtf8(vt.bstrVal));
                    }
                    VariantClear(&vt);
                    pObj->Release();
                }
                pEnum->Release();
            }
            SysFreeString(lang);
            SysFreeString(q);
            return val;
        };

        res.sysUuid = runSingleProp(L"SELECT UUID FROM Win32_ComputerSystemProduct", L"UUID");
        res.boardSerial = runSingleProp(L"SELECT SerialNumber FROM Win32_BaseBoard", L"SerialNumber");

        BSTR lang = SysAllocString(L"WQL");
        BSTR q = SysAllocString(L"SELECT DeviceID, Model, SerialNumber FROM Win32_DiskDrive");
        IEnumWbemClassObject* pEnum = nullptr;
        if (SUCCEEDED(pCim->ExecQuery(lang, q, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &pEnum)) && pEnum) {
            IWbemClassObject* pObj = nullptr;
            ULONG ret = 0;
            while (pEnum->Next(WBEM_INFINITE, 1, &pObj, &ret) == S_OK && ret > 0) {
                WmiHardwareInfo::WmiDisk d;
                VARIANT vtDev{}, vtModel{}, vtSerial{};
                VariantInit(&vtDev); VariantInit(&vtModel); VariantInit(&vtSerial);
                if (SUCCEEDED(pObj->Get(L"DeviceID", 0, &vtDev, nullptr, nullptr)) && vtDev.vt == VT_BSTR && vtDev.bstrVal)
                    d.deviceId = TrimCopy(WideToUtf8(vtDev.bstrVal));
                if (SUCCEEDED(pObj->Get(L"Model", 0, &vtModel, nullptr, nullptr)) && vtModel.vt == VT_BSTR && vtModel.bstrVal)
                    d.model = TrimCopy(WideToUtf8(vtModel.bstrVal));
                if (SUCCEEDED(pObj->Get(L"SerialNumber", 0, &vtSerial, nullptr, nullptr)) && vtSerial.vt == VT_BSTR && vtSerial.bstrVal)
                    d.serial = TrimCopy(WideToUtf8(vtSerial.bstrVal));
                VariantClear(&vtDev); VariantClear(&vtModel); VariantClear(&vtSerial);
                res.disks.push_back(std::move(d));
                pObj->Release();
            }
            pEnum->Release();
        }
        SysFreeString(lang);
        SysFreeString(q);
        pCim->Release();
    }

    if (IWbemServices* pStor = connectNs(L"ROOT\\Microsoft\\Windows\\Storage")) {
        BSTR lang = SysAllocString(L"WQL");
        BSTR q = SysAllocString(L"SELECT DeviceId, UniqueId, SerialNumber FROM MSFT_PhysicalDisk");
        IEnumWbemClassObject* pEnum = nullptr;
        if (SUCCEEDED(pStor->ExecQuery(lang, q, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &pEnum)) && pEnum) {
            IWbemClassObject* pObj = nullptr;
            ULONG ret = 0;
            while (pEnum->Next(WBEM_INFINITE, 1, &pObj, &ret) == S_OK && ret > 0) {
                WmiHardwareInfo::MsftDisk md;
                VARIANT vtId{}, vtUid{}, vtSer{};
                VariantInit(&vtId); VariantInit(&vtUid); VariantInit(&vtSer);
                if (SUCCEEDED(pObj->Get(L"DeviceId", 0, &vtId, nullptr, nullptr)) && vtId.vt == VT_BSTR && vtId.bstrVal)
                    md.deviceId = TrimCopy(WideToUtf8(vtId.bstrVal));
                if (SUCCEEDED(pObj->Get(L"UniqueId", 0, &vtUid, nullptr, nullptr)) && vtUid.vt == VT_BSTR && vtUid.bstrVal)
                    md.uniqueId = TrimCopy(WideToUtf8(vtUid.bstrVal));
                if (SUCCEEDED(pObj->Get(L"SerialNumber", 0, &vtSer, nullptr, nullptr)) && vtSer.vt == VT_BSTR && vtSer.bstrVal)
                    md.serial = TrimCopy(WideToUtf8(vtSer.bstrVal));
                VariantClear(&vtId); VariantClear(&vtUid); VariantClear(&vtSer);
                res.msftDisks.push_back(std::move(md));
                pObj->Release();
            }
            pEnum->Release();
        }
        SysFreeString(lang);
        SysFreeString(q);

        // SMART / Reliability Counters (PowerOnHours, Wear)
        BSTR lang2 = SysAllocString(L"WQL");
        BSTR q2 = SysAllocString(L"SELECT DeviceId, PowerOnHours, Wear FROM MSFT_StorageReliabilityCounter");
        IEnumWbemClassObject* pRelEnum = nullptr;
        if (SUCCEEDED(pStor->ExecQuery(lang2, q2, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &pRelEnum)) && pRelEnum) {
            IWbemClassObject* pObj = nullptr;
            ULONG ret = 0;
            while (pRelEnum->Next(WBEM_INFINITE, 1, &pObj, &ret) == S_OK && ret > 0) {
                WmiHardwareInfo::MsftReliability mr;
                VARIANT vtId{}, vtHrs{}, vtWear{};
                VariantInit(&vtId); VariantInit(&vtHrs); VariantInit(&vtWear);
                if (SUCCEEDED(pObj->Get(L"DeviceId", 0, &vtId, nullptr, nullptr)) && vtId.vt == VT_BSTR && vtId.bstrVal)
                    mr.deviceId = TrimCopy(WideToUtf8(vtId.bstrVal));
                if (SUCCEEDED(pObj->Get(L"PowerOnHours", 0, &vtHrs, nullptr, nullptr)) && vtHrs.vt != VT_NULL && vtHrs.vt != VT_EMPTY) {
                    mr.powerOnHours = ReadVariantU64(vtHrs);
                    mr.valid = true;
                }
                if (SUCCEEDED(pObj->Get(L"Wear", 0, &vtWear, nullptr, nullptr)) && vtWear.vt != VT_NULL && vtWear.vt != VT_EMPTY) {
                    mr.wear = ReadVariantU64(vtWear);
                }
                VariantClear(&vtId); VariantClear(&vtHrs); VariantClear(&vtWear);
                res.reliability.push_back(std::move(mr));
                pObj->Release();
            }
            pRelEnum->Release();
        }
        SysFreeString(lang2);
        SysFreeString(q2);
        pStor->Release();
    }

    pLoc->Release();
    if (shouldUninit) CoUninitialize();
    return res;
}

std::string GetSmbiosStringLocal(const uint8_t* tableStart, const uint8_t* tableEnd, uint8_t fixedLen, uint8_t strIndex) {
    if (strIndex == 0) return {};
    const uint8_t* p = tableStart + fixedLen;
    uint8_t cur = 1;
    while (p < tableEnd && *p != 0) {
        const char* s = reinterpret_cast<const char*>(p);
        size_t len = strnlen(s, static_cast<size_t>(tableEnd - p));
        if (cur == strIndex) return TrimCopy(std::string(s, len));
        p += len + 1;
        cur++;
    }
    return {};
}

void QuerySmbiosDeepAndAcpiAndCpuid(AntiSpooferReport& out, const std::vector<DeviceNode>& devices) {
    UINT rsmbSz = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
    if (rsmbSz >= 16 && rsmbSz < 256 * 1024) {
        std::vector<uint8_t> buf(rsmbSz);
        if (GetSystemFirmwareTable('RSMB', 0, buf.data(), rsmbSz) == rsmbSz) {
            uint32_t dataLen = *reinterpret_cast<const uint32_t*>(buf.data() + 4);
            if (8 + dataLen > rsmbSz) dataLen = rsmbSz - 8;
            const uint8_t* p = buf.data() + 8;
            const uint8_t* end = p + dataLen;
            while (p + 4 <= end) {
                uint8_t type = p[0], len = p[1];
                if (len < 4 || p + len > end) break;

                if (type == 0 && len >= 9) {
                    std::string bv = GetSmbiosStringLocal(p, end, len, p[4]);
                    std::string bver = GetSmbiosStringLocal(p, end, len, p[5]);
                    std::string bdate = GetSmbiosStringLocal(p, end, len, p[8]);
                    out.biosType0Info = bv + " / " + bver + " (" + bdate + ")";
                } else if (type == 3 && len >= 9) {
                    out.chassisType3Serial = GetSmbiosStringLocal(p, end, len, p[7]);
                } else if (type == 11 && len >= 5) {
                    out.oemType11Count += p[4];
                } else if (type == 17 && len >= 27) {
                    uint16_t sizeMb = *reinterpret_cast<const uint16_t*>(p + 12);
                    if (sizeMb > 0) {
                        out.dimmCount++;
                        std::string mfg = GetSmbiosStringLocal(p, end, len, p[23]);
                        std::string sn  = GetSmbiosStringLocal(p, end, len, p[24]);
                        std::string pn  = (len >= 27) ? GetSmbiosStringLocal(p, end, len, p[26]) : "";
                        std::string lowSn = ToLowerAscii(TrimCopy(sn));
                        bool ph = (lowSn.empty() || lowSn == "00000000" || lowSn == "000000000000" ||
                                   lowSn == "unknown" || lowSn == "none" || lowSn == "n/a" ||
                                   lowSn.find("default") != std::string::npos ||
                                   lowSn.find("to be filled") != std::string::npos ||
                                   lowSn.find("not specified") != std::string::npos);
                        if (!ph && CanonicalSerial(sn).size() >= 4) {
                            out.dimmSerials.push_back(mfg + " / " + pn + " [SN=" + sn + "]");
                        }
                    }
                }

                const uint8_t* s = p + len;
                while (s + 1 < end && !(s[0] == 0 && s[1] == 0)) s++;
                if (s + 2 > end) break;
                p = s + 2;
                if (type == 127) break;
            }
        }
    }

    UINT acpiSz = EnumSystemFirmwareTables('ACPI', nullptr, 0);
    if (acpiSz >= 4 && acpiSz < 64 * 1024) {
        std::vector<uint8_t> ids(acpiSz);
        if (EnumSystemFirmwareTables('ACPI', ids.data(), acpiSz) == acpiSz) {
            for (UINT off = 0; off + 4 <= acpiSz; off += 4) {
                if (std::memcmp(ids.data() + off, "FACP", 4) == 0) {
                    uint32_t tblId = *reinterpret_cast<const uint32_t*>(ids.data() + off);
                    UINT tsz = GetSystemFirmwareTable('ACPI', tblId, nullptr, 0);
                    if (tsz >= 36 && tsz < 65536) {
                        std::vector<uint8_t> tb(tsz);
                        if (GetSystemFirmwareTable('ACPI', tblId, tb.data(), tsz) == tsz) {
                            char oem[7]{};
                            std::memcpy(oem, tb.data() + 10, 6);
                            out.acpiFacpOemId = TrimCopy(oem);
                        }
                    }
                    break;
                }
            }
        }
    }

    std::map<std::string, int> subsysCounts;
    for (const auto& d : devices) {
        if (d.category != "PCIe") continue;
        auto pos = d.hardwareId.find("SUBSYS_");
        if (pos != std::string::npos && pos + 15 <= d.hardwareId.size()) {
            std::string subsysVendor = ToLowerAscii(d.hardwareId.substr(pos + 11, 4));
            if (subsysVendor == "1458") subsysCounts["Gigabyte"]++;
            else if (subsysVendor == "1043") subsysCounts["ASUS"]++;
            else if (subsysVendor == "1462") subsysCounts["MSI"]++;
            else if (subsysVendor == "1849") subsysCounts["ASRock"]++;
        }
    }
    int bestCnt = 0;
    for (const auto& kv : subsysCounts) {
        if (kv.second > bestCnt) {
            bestCnt = kv.second;
            out.pciBoardSubsysVendor = kv.first;
        }
    }

    int cpuInfo[4]{};
    __cpuid(cpuInfo, 1);
    out.cpuidLeaf1Sig = static_cast<uint32_t>(cpuInfo[0]);

    char brand[49]{};
    int regs[4]{};
    __cpuid(regs, 0x80000000);
    if (static_cast<unsigned int>(regs[0]) >= 0x80000004u) {
        __cpuid(reinterpret_cast<int*>(brand), 0x80000002);
        __cpuid(reinterpret_cast<int*>(brand + 16), 0x80000003);
        __cpuid(reinterpret_cast<int*>(brand + 32), 0x80000004);
        out.cpuidBrand = TrimCopy(brand);
    }
    out.regCpuName = ReadRegString(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", L"ProcessorNameString");
}

std::vector<std::pair<std::string, std::string>> CollectRegistryScsiEntries() {
    std::vector<std::pair<std::string, std::string>> out;
    HKEY hScsi = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"HARDWARE\\DEVICEMAP\\Scsi", 0, KEY_READ, &hScsi) != ERROR_SUCCESS) return out;

    wchar_t portName[128]{};
    for (DWORD p = 0;; ++p) {
        DWORD pLen = 128;
        if (RegEnumKeyExW(hScsi, p, portName, &pLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        HKEY hPort = nullptr;
        if (RegOpenKeyExW(hScsi, portName, 0, KEY_READ, &hPort) != ERROR_SUCCESS) continue;
        wchar_t busName[128]{};
        for (DWORD b = 0;; ++b) {
            DWORD bLen = 128;
            if (RegEnumKeyExW(hPort, b, busName, &bLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            HKEY hBus = nullptr;
            if (RegOpenKeyExW(hPort, busName, 0, KEY_READ, &hBus) != ERROR_SUCCESS) continue;
            wchar_t tgtName[128]{};
            for (DWORD t = 0;; ++t) {
                DWORD tLen = 128;
                if (RegEnumKeyExW(hBus, t, tgtName, &tLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
                HKEY hTgt = nullptr;
                if (RegOpenKeyExW(hBus, tgtName, 0, KEY_READ, &hTgt) != ERROR_SUCCESS) continue;
                wchar_t lunName[128]{};
                for (DWORD l = 0;; ++l) {
                    DWORD lLen = 128;
                    if (RegEnumKeyExW(hTgt, l, lunName, &lLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
                    HKEY hLun = nullptr;
                    if (RegOpenKeyExW(hTgt, lunName, 0, KEY_READ, &hLun) != ERROR_SUCCESS) continue;
                    wchar_t idBuf[256]{}, snBuf[256]{};
                    DWORD idSz = sizeof(idBuf), snSz = sizeof(snBuf);
                    std::string ident, ser;
                    if (RegQueryValueExW(hLun, L"Identifier", nullptr, nullptr, reinterpret_cast<LPBYTE>(idBuf), &idSz) == ERROR_SUCCESS)
                        ident = TrimCopy(WideToUtf8(idBuf));
                    if (RegQueryValueExW(hLun, L"SerialNumber", nullptr, nullptr, reinterpret_cast<LPBYTE>(snBuf), &snSz) == ERROR_SUCCESS)
                        ser = TrimCopy(WideToUtf8(snBuf));
                    if (!ident.empty() || !ser.empty()) out.push_back({ ident, ser });
                    RegCloseKey(hLun);
                }
                RegCloseKey(hTgt);
            }
            RegCloseKey(hBus);
        }
        RegCloseKey(hPort);
    }
    RegCloseKey(hScsi);
    return out;
}

bool LooksSyntheticSerial(const std::string& raw) {
    std::string c = CanonicalSerial(raw);
    if (c.size() < 4) return false;
    std::set<char> uniq(c.begin(), c.end());
    if (uniq.size() <= 2) return true;
    if (c == "12345678" || c == "123456789" || c == "1234567890" || c == "01234567" ||
        c == "ABCDEF12" || c == "TOBEFILLED" || c == "TOBEFILLEDBYOOEM" || c == "TOBEFILLEDBYOEM") {
        return true;
    }
    return false;
}

bool IsLowEntropySyntheticGuid(const std::string& rawUuid) {
    std::string c = CanonicalSerial(rawUuid);
    if (c.size() < 16) return false;
    std::set<char> uniq(c.begin(), c.end());
    // Real RFC-4122 / OEM UUIDs have high hex entropy; synthetic spoofer seeds like 11112222... or DEADBEEF0000... have <= 6 distinct digits or repeated runs
    if (uniq.size() <= 5) return true;
    int maxRun = 1, curRun = 1;
    for (size_t i = 1; i < c.size(); ++i) {
        if (c[i] == c[i - 1]) { curRun++; maxRun = (std::max)(maxRun, curRun); }
        else curRun = 1;
    }
    return maxRun >= 8;
}

void QueryStorageChannels(AntiSpooferReport& out, const WmiHardwareInfo& wmi) {
    DWORD volSerial = 0;
    if (GetVolumeInformationW(L"C:\\", nullptr, 0, &volSerial, nullptr, nullptr, nullptr, 0)) {
        out.cVolumeSerial = volSerial;
    }

    {
        HKEY hMd = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\MountedDevices", 0, KEY_READ, &hMd) == ERROR_SUCCESS) {
            BYTE mdBuf[128]{};
            DWORD mdLen = sizeof(mdBuf), type = 0;
            if (RegQueryValueExW(hMd, L"\\DosDevices\\C:", nullptr, &type, mdBuf, &mdLen) == ERROR_SUCCESS && mdLen > 0) {
                out.mountedDevicesCHex = BytesToHex(mdBuf, (std::min<DWORD>)(mdLen, 24));
            }
            RegCloseKey(hMd);
        }
    }

    auto regScsi = CollectRegistryScsiEntries();

    for (int idx = 0; idx < 4; ++idx) {
        std::wstring path = L"\\\\.\\PhysicalDrive" + std::to_wstring(idx);
        HANDLE hDev = CreateFileW(path.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (hDev == INVALID_HANDLE_VALUE) continue;

        StorageChannelIdentity st;
        st.drivePath = WideToUtf8(path);

        STORAGE_PROPERTY_QUERY q{};
        q.PropertyId = StorageDeviceProperty;
        q.QueryType = PropertyStandardQuery;
        BYTE buf[2048]{};
        DWORD returned = 0;
        if (DeviceIoControl(hDev, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), buf, sizeof(buf), &returned, nullptr) &&
            returned >= sizeof(STORAGE_DEVICE_DESCRIPTOR)) {
            const auto* desc = reinterpret_cast<const STORAGE_DEVICE_DESCRIPTOR*>(buf);
            auto safeOffsetStr = [&](DWORD off) -> std::string {
                if (off == 0 || off >= returned) return {};
                return TrimCopy(std::string(reinterpret_cast<const char*>(buf + off)));
            };
            st.ioctlVendor = safeOffsetStr(desc->VendorIdOffset);
            st.ioctlProduct = safeOffsetStr(desc->ProductIdOffset);
            st.ioctlFwRevision = safeOffsetStr(desc->ProductRevisionOffset);
            st.ioctlSerial = safeOffsetStr(desc->SerialNumberOffset);
        }

        HANDLE hRead = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (hRead != INVALID_HANDLE_VALUE) {
            BYTE layoutBuf[4096]{};
            DWORD layoutRet = 0;
            if (DeviceIoControl(hRead, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, nullptr, 0, layoutBuf, sizeof(layoutBuf), &layoutRet, nullptr) &&
                layoutRet >= sizeof(DRIVE_LAYOUT_INFORMATION_EX)) {
                const auto* lay = reinterpret_cast<const DRIVE_LAYOUT_INFORMATION_EX*>(layoutBuf);
                if (lay->PartitionStyle == PARTITION_STYLE_GPT) {
                    const GUID& g = lay->Gpt.DiskId;
                    std::ostringstream oss;
                    oss << std::uppercase << std::hex << std::setfill('0')
                        << std::setw(8) << g.Data1 << "-" << std::setw(4) << g.Data2 << "-" << std::setw(4) << g.Data3 << "-";
                    for (int k = 0; k < 2; ++k) oss << std::setw(2) << (unsigned)g.Data4[k];
                    oss << "-";
                    for (int k = 2; k < 8; ++k) oss << std::setw(2) << (unsigned)g.Data4[k];
                    st.gptDiskGuid = oss.str();
                }
            }
            CloseHandle(hRead);
        }
        CloseHandle(hDev);

        for (const auto& wd : wmi.disks) {
            if (ToLowerAscii(wd.deviceId) == ToLowerAscii(st.drivePath)) {
                st.wmiSerial = wd.serial;
                break;
            }
        }
        std::string idxStr = std::to_string(idx);
        for (const auto& md : wmi.msftDisks) {
            if (md.deviceId == idxStr) {
                st.msftUniqueId = md.uniqueId;
                st.msftSerial = md.serial;
                break;
            }
        }
        for (const auto& mr : wmi.reliability) {
            if (mr.deviceId == idxStr && mr.valid) {
                st.smartReadable = true;
                st.powerOnHours = mr.powerOnHours;
                st.wearPct = mr.wear;
                break;
            }
        }
        for (const auto& r : regScsi) {
            if (!st.ioctlProduct.empty() && ToLowerAscii(r.first).find(ToLowerAscii(st.ioctlProduct.substr(0, (std::min<size_t>)(8, st.ioctlProduct.size())))) != std::string::npos) {
                st.regScsiIdentifier = r.first + (r.second.empty() ? "" : (" [" + r.second + "]"));
                break;
            }
        }

        std::string cIoctl = CanonicalSerial(st.ioctlSerial);
        std::string cWmi   = CanonicalSerial(st.wmiSerial);
        std::string cMsft  = CanonicalSerial(st.msftSerial);
        if ((!cIoctl.empty() && !cWmi.empty() && cIoctl != cWmi) ||
            (!cIoctl.empty() && !cMsft.empty() && cIoctl != cMsft)) {
            st.serialMismatch = true;
        }
        if (LooksSyntheticSerial(st.ioctlSerial) || LooksSyntheticSerial(st.wmiSerial) || LooksSyntheticSerial(st.msftSerial)) {
            st.syntheticPattern = true;
        }
        out.drives.push_back(std::move(st));
    }
}

std::string FindRegNetworkAddressOverride(const std::string& adapterGuid) {
    HKEY hClass = nullptr;
    const wchar_t* kNetClass = L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}";
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kNetClass, 0, KEY_READ, &hClass) != ERROR_SUCCESS) return {};

    std::string found;
    wchar_t sub[64]{};
    for (DWORD i = 0;; ++i) {
        DWORD sz = 64;
        if (RegEnumKeyExW(hClass, i, sub, &sz, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        std::wstring full = std::wstring(kNetClass) + L"\\" + sub;
        std::string cfgId = ReadRegString(HKEY_LOCAL_MACHINE, full.c_str(), L"NetCfgInstanceId");
        if (ToLowerAscii(cfgId) == ToLowerAscii(adapterGuid)) {
            found = ReadRegString(HKEY_LOCAL_MACHINE, full.c_str(), L"NetworkAddress");
            break;
        }
    }
    RegCloseKey(hClass);
    return found;
}

void QueryNicAndGatewayAndWifi(AntiSpooferReport& out) {
    ULONG bufLen = 32 * 1024;
    std::vector<BYTE> buf(bufLen);
    auto* addrs = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data());
    ULONG ret = GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_GATEWAYS, nullptr, addrs, &bufLen);
    if (ret == ERROR_BUFFER_OVERFLOW) {
        buf.resize(bufLen);
        addrs = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data());
        ret = GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_GATEWAYS, nullptr, addrs, &bufLen);
    }

    uint32_t gwAddrV4 = 0;
    if (ret == NO_ERROR) {
        for (auto* a = addrs; a != nullptr; a = a->Next) {
            if (a->OperStatus != IfOperStatusUp) continue;
            if (a->IfType != IF_TYPE_ETHERNET_CSMACD && a->IfType != IF_TYPE_IEEE80211) continue;
            std::string desc = a->Description ? WideToUtf8(a->Description) : "";
            std::string lowDesc = ToLowerAscii(desc);
            if (lowDesc.find("vethernet") != std::string::npos || lowDesc.find("hyper-v") != std::string::npos ||
                lowDesc.find("vmware") != std::string::npos || lowDesc.find("virtualbox") != std::string::npos ||
                lowDesc.find("vpn") != std::string::npos || lowDesc.find("wintun") != std::string::npos) {
                continue;
            }

            if (gwAddrV4 == 0 && a->FirstGatewayAddress && a->FirstGatewayAddress->Address.lpSockaddr &&
                a->FirstGatewayAddress->Address.lpSockaddr->sa_family == AF_INET) {
                const auto* sin = reinterpret_cast<const sockaddr_in*>(a->FirstGatewayAddress->Address.lpSockaddr);
                gwAddrV4 = sin->sin_addr.s_addr;
                char ipBuf[64]{};
                inet_ntop(AF_INET, &sin->sin_addr, ipBuf, sizeof(ipBuf));
                out.gatewayIp = ipBuf;
            }

            NicChannelIdentity nic;
            nic.description = desc;
            nic.adapterGuid = a->AdapterName ? a->AdapterName : "";
            if (a->PhysicalAddressLength == 6) nic.currentMac = FormatMacBytes(a->PhysicalAddress, 6);
            nic.regNetworkAddressOverride = FindRegNetworkAddressOverride(nic.adapterGuid);

            if (!nic.adapterGuid.empty()) {
                std::wstring devPath = L"\\\\.\\" + std::wstring(nic.adapterGuid.begin(), nic.adapterGuid.end());
                HANDLE hNic = CreateFileW(devPath.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
                if (hNic != INVALID_HANDLE_VALUE) {
                    DWORD oidPerm = OID_802_3_PERMANENT_ADDRESS;
                    BYTE permMac[6]{};
                    DWORD retBytes = 0;
                    if (DeviceIoControl(hNic, IOCTL_NDIS_QUERY_GLOBAL_STATS, &oidPerm, sizeof(oidPerm), permMac, sizeof(permMac), &retBytes, nullptr) &&
                        retBytes == 6) {
                        nic.ndisQueried = true;
                        nic.permanentMac = FormatMacBytes(permMac, 6);
                        // Physical PCIe Ethernet hardware NICs never have Locally-Administered bit (0x02) burned into factory EEPROM!
                        bool isKnownPhysEth = (a->IfType == IF_TYPE_ETHERNET_CSMACD) &&
                                              (lowDesc.find("realtek") != std::string::npos ||
                                               lowDesc.find("intel") != std::string::npos ||
                                               lowDesc.find("killer") != std::string::npos ||
                                               lowDesc.find("broadcom") != std::string::npos ||
                                               lowDesc.find("marvell") != std::string::npos ||
                                               lowDesc.find("aquantia") != std::string::npos);
                        if (isKnownPhysEth && (permMac[0] & 0x02) != 0) {
                            nic.macSpoofDetected = true;
                            out.nicLaaPermSpoofed = true;
                        }
                    }
                    CloseHandle(hNic);
                }
            }

            if (!nic.regNetworkAddressOverride.empty() ||
                (nic.ndisQueried && !nic.permanentMac.empty() && !nic.currentMac.empty() &&
                 CanonicalSerial(nic.permanentMac) != CanonicalSerial(nic.currentMac))) {
                nic.macSpoofDetected = true;
            }
            if (out.nicOuiVendor.empty() && (!nic.permanentMac.empty() || !nic.currentMac.empty())) {
                std::string macRef = CanonicalSerial(nic.permanentMac.empty() ? nic.currentMac : nic.permanentMac);
                if (macRef.rfind("18C04D", 0) == 0 || macRef.rfind("B42E99", 0) == 0 || macRef.rfind("D85ED3", 0) == 0) {
                    out.nicOuiVendor = "Gigabyte";
                }
            }
            out.nics.push_back(std::move(nic));
        }
    }

    // Lookup physical Gateway Router MAC in ARP cache
    if (gwAddrV4 != 0) {
        PMIB_IPNET_TABLE2 pNetTable = nullptr;
        if (GetIpNetTable2(AF_INET, &pNetTable) == NO_ERROR && pNetTable) {
            for (ULONG i = 0; i < pNetTable->NumEntries; ++i) {
                const auto& row = pNetTable->Table[i];
                if (row.Address.Ipv4.sin_addr.s_addr == gwAddrV4 && row.PhysicalAddressLength == 6) {
                    out.gatewayMac = FormatMacBytes(row.PhysicalAddress, 6);
                    break;
                }
            }
            FreeMibTable(pNetTable);
        }
    }

    // Dynamic Wi-Fi BSSID count if wlanapi service exists
    HMODULE hWlan = LoadLibraryW(L"wlanapi.dll");
    if (hWlan) {
        using PFN_WlanOpenHandle = DWORD(WINAPI*)(DWORD, PVOID, PDWORD, PHANDLE);
        using PFN_WlanCloseHandle = DWORD(WINAPI*)(HANDLE, PVOID);
        using PFN_WlanEnumInterfaces = DWORD(WINAPI*)(HANDLE, PVOID, PWLAN_INTERFACE_INFO_LIST*);
        using PFN_WlanGetNetworkBssList = DWORD(WINAPI*)(HANDLE, const GUID*, const PDOT11_SSID, DOT11_BSS_TYPE, BOOL, PVOID, PWLAN_BSS_LIST*);
        using PFN_WlanFreeMemory = VOID(WINAPI*)(PVOID);

        auto pOpen = reinterpret_cast<PFN_WlanOpenHandle>(GetProcAddress(hWlan, "WlanOpenHandle"));
        auto pClose = reinterpret_cast<PFN_WlanCloseHandle>(GetProcAddress(hWlan, "WlanCloseHandle"));
        auto pEnum = reinterpret_cast<PFN_WlanEnumInterfaces>(GetProcAddress(hWlan, "WlanEnumInterfaces"));
        auto pBss = reinterpret_cast<PFN_WlanGetNetworkBssList>(GetProcAddress(hWlan, "WlanGetNetworkBssList"));
        auto pFree = reinterpret_cast<PFN_WlanFreeMemory>(GetProcAddress(hWlan, "WlanFreeMemory"));

        HANDLE hCli = nullptr;
        DWORD negVer = 0;
        if (pOpen && pClose && pEnum && pBss && pFree && pOpen(2, nullptr, &negVer, &hCli) == ERROR_SUCCESS && hCli) {
            PWLAN_INTERFACE_INFO_LIST pIfList = nullptr;
            if (pEnum(hCli, nullptr, &pIfList) == ERROR_SUCCESS && pIfList) {
                for (DWORD i = 0; i < pIfList->dwNumberOfItems; ++i) {
                    PWLAN_BSS_LIST pBssList = nullptr;
                    if (pBss(hCli, &pIfList->InterfaceInfo[i].InterfaceGuid, nullptr, dot11_BSS_type_any, FALSE, nullptr, &pBssList) == ERROR_SUCCESS && pBssList) {
                        out.wifiBssidCount += static_cast<int>(pBssList->dwNumberOfItems);
                        pFree(pBssList);
                    }
                }
                pFree(pIfList);
            }
            pClose(hCli, nullptr);
        }
        FreeLibrary(hWlan);
    }
}


} // namespace kry::as_detail
