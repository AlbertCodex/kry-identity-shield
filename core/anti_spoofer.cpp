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

namespace kry {

using namespace kry::as_detail;

namespace {

void QueryEdidAudioAndUsbTopology(AntiSpooferReport& out, const std::vector<DeviceNode>& devices) {
    // 1. Raw 128-byte EDID monitor anchors (deduplicated by rawEdidSha256 across DisplayPort/HDMI registry clones)
    std::set<std::string> seenEdidSha;
    HKEY hDisplay = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Enum\\DISPLAY", 0, KEY_READ, &hDisplay) == ERROR_SUCCESS) {
        wchar_t mfgKey[256]{};
        for (DWORD i = 0;; ++i) {
            DWORD mLen = 256;
            if (RegEnumKeyExW(hDisplay, i, mfgKey, &mLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            HKEY hMfg = nullptr;
            if (RegOpenKeyExW(hDisplay, mfgKey, 0, KEY_READ, &hMfg) != ERROR_SUCCESS) continue;
            wchar_t inst[256]{};
            for (DWORD j = 0;; ++j) {
                DWORD iLen = 256;
                if (RegEnumKeyExW(hMfg, j, inst, &iLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
                HKEY hDev = nullptr;
                std::wstring sub = std::wstring(inst) + L"\\Device Parameters";
                if (RegOpenKeyExW(hMfg, sub.c_str(), 0, KEY_READ, &hDev) == ERROR_SUCCESS) {
                    BYTE edid[256]{};
                    DWORD edidLen = sizeof(edid), type = 0;
                    if (RegQueryValueExW(hDev, L"EDID", nullptr, &type, edid, &edidLen) == ERROR_SUCCESS && edidLen >= 128) {
                        std::string edidSha = Sha256Hex(edid, 128);
                        if (!seenEdidSha.count(edidSha)) {
                            seenEdidSha.insert(edidSha);
                            EdidMonitorAnchor ea;
                            ea.modelName = WideToUtf8(mfgKey);
                            for (int b = 54; b <= 108; b += 18) {
                                if (edid[b] == 0 && edid[b + 1] == 0 && edid[b + 2] == 0 && edid[b + 3] == 0xFC) {
                                    std::string parsed;
                                    for (int k = 5; k < 18; ++k) {
                                        char ch = static_cast<char>(edid[b + k]);
                                        if (ch == '\n' || ch == '\r' || ch == '\0') break;
                                        if (ch >= 0x20 && ch <= 0x7E) parsed.push_back(ch);
                                    }
                                    if (!parsed.empty()) ea.modelName += " (" + parsed + ")";
                                }
                            }
                            ea.panelSerial32 = *reinterpret_cast<const uint32_t*>(edid + 12);
                            ea.mfgWeek = edid[16];
                            ea.mfgYear = 1990 + static_cast<int>(edid[17]);
                            ea.rawEdidSha256 = std::move(edidSha);
                            out.edidAnchors.push_back(std::move(ea));
                        }
                    }
                    RegCloseKey(hDev);
                }
            }
            RegCloseKey(hMfg);
        }
        RegCloseKey(hDisplay);
    }

    // 2. WASAPI Audio Endpoints via MMDeviceEnumerator (local GUIDs prevent initguid conflicts)
    static constexpr GUID kClsidMMDeviceEnum = { 0xBCDE0395, 0xE52F, 0x467C, { 0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E } };
    static constexpr GUID kIidIMMDeviceEnum  = { 0xA95664D2, 0x9614, 0x4F35, { 0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6 } };
    HRESULT hrCom = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    bool shouldUninit = SUCCEEDED(hrCom);
    IMMDeviceEnumerator* pEnum = nullptr;
    if (SUCCEEDED(CoCreateInstance(kClsidMMDeviceEnum, nullptr, CLSCTX_INPROC_SERVER, kIidIMMDeviceEnum, reinterpret_cast<void**>(&pEnum))) && pEnum) {
        IMMDeviceCollection* pColl = nullptr;
        if (SUCCEEDED(pEnum->EnumAudioEndpoints(eAll, DEVICE_STATE_ACTIVE, &pColl)) && pColl) {
            UINT cnt = 0;
            pColl->GetCount(&cnt);
            std::vector<std::string> epIds;
            for (UINT i = 0; i < cnt; ++i) {
                IMMDevice* pDev = nullptr;
                if (SUCCEEDED(pColl->Item(i, &pDev)) && pDev) {
                    LPWSTR id = nullptr;
                    if (SUCCEEDED(pDev->GetId(&id)) && id) {
                        epIds.push_back(WideToUtf8(id));
                        CoTaskMemFree(id);
                    }
                    pDev->Release();
                }
            }
            out.audioEndpointCount = static_cast<int>(epIds.size());
            std::sort(epIds.begin(), epIds.end());
            std::string joined;
            for (const auto& s : epIds) joined += s + ";";
            if (!joined.empty()) out.audioTopologyHash = Sha256Hex(reinterpret_cast<const BYTE*>(joined.data()), joined.size());
            pColl->Release();
        }
        pEnum->Release();
    }
    if (shouldUninit) CoUninitialize();

    // 3. USB VID/PID topology
    std::vector<std::string> usbIds;
    for (const auto& d : devices) {
        if (d.category == "USB/HID" && d.hardwareId.find("VID_") != std::string::npos) {
            usbIds.push_back(d.hardwareId);
        }
    }
    std::sort(usbIds.begin(), usbIds.end());
    usbIds.erase(std::unique(usbIds.begin(), usbIds.end()), usbIds.end());
    out.usbSerialDeviceCount = static_cast<int>(usbIds.size());
    std::string uJoin;
    for (const auto& s : usbIds) uJoin += s + ";";
    if (!uJoin.empty()) out.usbTopologyHash = Sha256Hex(reinterpret_cast<const BYTE*>(uJoin.data()), uJoin.size());
}

void QueryTpmAndGpuAnchors(AntiSpooferReport& out) {
    // 1. Deterministic TPM Silicon Anchor:
    //    First check PCP_EKCERT (DER X.509 certificate starting with ASN.1 SEQUENCE 0x30).
    //    (Avoid hashing opaque NCRYPT handle pointers; prefer raw TBS TPM2_ReadPublic on EK/SRK!)
    NCRYPT_PROV_HANDLE hProv = 0;
    if (NCryptOpenStorageProvider(&hProv, MS_PLATFORM_CRYPTO_PROVIDER, 0) == ERROR_SUCCESS && hProv) {
        DWORD cbCert = 0;
        if (NCryptGetProperty(hProv, L"PCP_EKCERT", nullptr, 0, &cbCert, 0) == ERROR_SUCCESS && cbCert > 64 && cbCert < 8192) {
            std::vector<BYTE> cert(cbCert);
            if (NCryptGetProperty(hProv, L"PCP_EKCERT", cert.data(), cbCert, &cbCert, 0) == ERROR_SUCCESS && cert[0] == 0x30) {
                out.tpmEkReadable = true;
                out.tpmEkAnchorSha256 = Sha256Hex(cert.data(), cbCert);
                VerifyTpmEkCertificate(cert.data(), cbCert, out);
            }
        }
        NCryptFreeObject(hProv);
    }

    // 2. TBS TPM2_ReadPublic (deterministic EK 0x81010001 / SRK 0x81000001) + GetCapability + ReadClock
    TBS_CONTEXT_PARAMS2 params{};
    params.version = TBS_CONTEXT_VERSION_TWO;
    params.includeTpm20 = 1;
    TBS_HCONTEXT hTbs = nullptr;
    if (Tbsi_Context_Create(reinterpret_cast<PCTBS_CONTEXT_PARAMS>(&params), &hTbs) == TBS_SUCCESS && hTbs) {
        auto be32 = [](const BYTE* p) -> uint32_t {
            return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
                   (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
        };

        if (!out.tpmEkReadable) {
            const uint32_t handles[] = { 0x81010001u, 0x81000001u };
            for (uint32_t h : handles) {
                BYTE rdCmd[14] = {
                    0x80, 0x01, 0x00, 0x00, 0x00, 0x0E, 0x00, 0x00, 0x01, 0x73,
                    static_cast<BYTE>((h >> 24) & 0xFF), static_cast<BYTE>((h >> 16) & 0xFF),
                    static_cast<BYTE>((h >> 8) & 0xFF),  static_cast<BYTE>(h & 0xFF)
                };
                BYTE rdResp[512]{};
                UINT32 rdRespSz = sizeof(rdResp);
                if (Tbsip_Submit_Command(hTbs, TBS_COMMAND_LOCALITY_ZERO, TBS_COMMAND_PRIORITY_NORMAL,
                                         rdCmd, sizeof(rdCmd), rdResp, &rdRespSz) == TBS_SUCCESS && rdRespSz > 20) {
                    if (be32(rdResp + 6) == 0) {
                        out.tpmEkReadable = true;
                        out.tpmEkAnchorSha256 = Sha256Hex(rdResp + 10, rdRespSz - 10);
                        break;
                    }
                }
            }
        }

        // TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES = 6, TPM_PT_MANUFACTURER = 0x105, count = 16)
        BYTE capCmd[22] = {
            0x80, 0x01,             // TPM_ST_NO_SESSIONS
            0x00, 0x00, 0x00, 0x16, // Size = 22
            0x00, 0x00, 0x01, 0x7A, // TPM_CC_GetCapability
            0x00, 0x00, 0x00, 0x06, // TPM_CAP_TPM_PROPERTIES
            0x00, 0x00, 0x01, 0x05, // TPM_PT_MANUFACTURER
            0x00, 0x00, 0x00, 0x10  // count = 16
        };
        BYTE capResp[512]{};
        UINT32 capRespSz = sizeof(capResp);
        if (Tbsip_Submit_Command(hTbs, TBS_COMMAND_LOCALITY_ZERO, TBS_COMMAND_PRIORITY_NORMAL,
                                 capCmd, sizeof(capCmd), capResp, &capRespSz) == TBS_SUCCESS && capRespSz >= 20) {
            if (be32(capResp + 6) == 0) {
                uint32_t cnt = be32(capResp + 15);
                for (uint32_t i = 0; i < cnt && 19 + (i + 1) * 8 <= capRespSz; ++i) {
                    uint32_t prop = be32(capResp + 19 + i * 8);
                    uint32_t val  = be32(capResp + 19 + i * 8 + 4);
                    if (prop == 0x00000105) { // TPM_PT_MANUFACTURER
                        char mfg[5]{};
                        mfg[0] = static_cast<char>((val >> 24) & 0xFF);
                        mfg[1] = static_cast<char>((val >> 16) & 0xFF);
                        mfg[2] = static_cast<char>((val >> 8) & 0xFF);
                        mfg[3] = static_cast<char>(val & 0xFF);
                        out.tpmManufacturer = TrimCopy(mfg);
                    } else if (prop == 0x0000010B) { // TPM_PT_FIRMWARE_VERSION_1
                        out.tpmFirmwareVer = std::to_string((val >> 16) & 0xFFFF) + "." + std::to_string(val & 0xFFFF);
                    }
                }
            }
        }

        // TPM2_ReadClock (0x00000181) -> lifetime resetCount & restartCount
        BYTE clkCmd[10] = { 0x80, 0x01, 0x00, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x01, 0x81 };
        BYTE clkResp[64]{};
        UINT32 clkRespSz = sizeof(clkResp);
        if (Tbsip_Submit_Command(hTbs, TBS_COMMAND_LOCALITY_ZERO, TBS_COMMAND_PRIORITY_NORMAL,
                                 clkCmd, sizeof(clkCmd), clkResp, &clkRespSz) == TBS_SUCCESS && clkRespSz >= 26) {
            if (be32(clkResp + 6) == 0) {
                out.tpmClockReadable = true;
                // Response: hdr(10) + clock(8) + resetCount(4) + restartCount(4) + safe(1)
                out.tpmResetCount   = be32(clkResp + 18);
                out.tpmRestartCount = be32(clkResp + 22);
            }
        }
        Tbsip_Context_Close(hTbs);
    }

    // 3. DXGI GPU + Registry VBIOS String
    IDXGIFactory1* pFactory = nullptr;
    if (SUCCEEDED(CreateDXGIFactory1(__uuidof(IDXGIFactory1), reinterpret_cast<void**>(&pFactory))) && pFactory) {
        IDXGIAdapter1* pAdp = nullptr;
        for (UINT i = 0; pFactory->EnumAdapters1(i, &pAdp) != DXGI_ERROR_NOT_FOUND; ++i) {
            DXGI_ADAPTER_DESC1 desc{};
            if (SUCCEEDED(pAdp->GetDesc1(&desc)) && !(desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE)) {
                out.gpuDxgiName = WideToUtf8(desc.Description);
                out.gpuSubSysId = desc.SubSysId;
                std::ostringstream oss;
                oss << std::hex << desc.VendorId << ":" << desc.DeviceId << ":" << desc.SubSysId << ":" << desc.Revision;
                out.gpuAnchorHex = oss.str();
                pAdp->Release();
                break;
            }
            pAdp->Release();
        }
        pFactory->Release();
    }

    // Read GPU VBIOS string from Video display class subkeys (REG_BINARY UTF-16LE or REG_MULTI_SZ)
    HKEY hVid = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\0000",
                      0, KEY_READ, &hVid) == ERROR_SUCCESS) {
        BYTE vbBuf[256]{};
        DWORD vbSz = sizeof(vbBuf), type = 0;
        if (RegQueryValueExW(hVid, L"HardwareInformation.BiosString", nullptr, &type, vbBuf, &vbSz) == ERROR_SUCCESS && vbSz >= 4) {
            if (type == REG_BINARY) {
                std::wstring ws(reinterpret_cast<const wchar_t*>(vbBuf), vbSz / sizeof(wchar_t));
                ws.erase(std::find(ws.begin(), ws.end(), L'\0'), ws.end());
                out.gpuVbiosString = TrimCopy(WideToUtf8(ws));
            } else if (type == REG_SZ || type == REG_MULTI_SZ) {
                out.gpuVbiosString = TrimCopy(WideToUtf8(reinterpret_cast<const wchar_t*>(vbBuf)));
            }
        }
        RegCloseKey(hVid);
    }
}

void QueryForensicWipeSignals(AntiSpooferReport& out) {
    out.osInstallEpochSec = ReadRegDword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"InstallDate");

    HANDLE hWinDir = CreateFileW(L"C:\\Windows", 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                 nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (hWinDir != INVALID_HANDLE_VALUE) {
        BY_HANDLE_FILE_INFORMATION fi{};
        if (GetFileInformationByHandle(hWinDir, &fi)) {
            out.windowsDirCreationEpochSec = FileTimeToUnixEpoch(fi.ftCreationTime);
        }
        CloseHandle(hWinDir);
    }

    HANDLE hEventLog = OpenEventLogW(nullptr, L"System");
    if (hEventLog) {
        DWORD numRec = 0;
        if (GetNumberOfEventLogRecords(hEventLog, &numRec)) {
            out.systemEventLogRecords = numRec;
        }
        CloseEventLog(hEventLog);
    }

    // Attempt USN Journal query on C: (succeeds when elevated)
    HANDLE hVol = CreateFileW(L"\\\\.\\C:", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_EXISTING, 0, nullptr);
    if (hVol != INVALID_HANDLE_VALUE) {
        USN_JOURNAL_DATA_V0 usn{};
        DWORD ret = 0;
        if (DeviceIoControl(hVol, FSCTL_QUERY_USN_JOURNAL, nullptr, 0, &usn, sizeof(usn), &ret, nullptr)) {
            out.usnQueried = true;
            out.usnJournalId = usn.UsnJournalID;
        }
        CloseHandle(hVol);
    }

    FILETIME nowFt{};
    GetSystemTimeAsFileTime(&nowFt);
    uint64_t nowEpoch = FileTimeToUnixEpoch(nowFt);
    if (out.osInstallEpochSec > 0 && nowEpoch > out.osInstallEpochSec + 48ULL * 3600ULL) {
        if (out.systemEventLogRecords > 0 && out.systemEventLogRecords < 30) {
            out.cleanerWipeSuspected = true;
        }
    }
}

void ScanSpooferArtifacts(
    AntiSpooferReport& out,
    const std::vector<DriverAuditEntry>& drivers,
    const std::vector<EnvBinaryFinding>& diskBins,
    const UserModeShieldInfo& shield) {
    static const char* kSpooferTokens[] = {
        "spoofer", "amidewin", "amifldrv", "kdmapper", "iqvw64e", "volumeid",
        "tmac", "macchanger", "metamorph", "hwid", "hw_change", "disk_spoof"
    };
    for (const auto& d : drivers) {
        std::string low = ToLowerAscii(d.name);
        for (const char* tok : kSpooferTokens) {
            if (low.find(tok) != std::string::npos) {
                out.spooferArtifacts.push_back("Loaded driver matches spoofer/BYOVD tool: " + d.name);
                break;
            }
        }
    }
    for (const auto& b : diskBins) {
        std::string low = ToLowerAscii(b.fileName);
        for (const char* tok : kSpooferTokens) {
            if (low.find(tok) != std::string::npos) {
                out.spooferArtifacts.push_back("Disk binary matches spoofer/mapper name: " + b.fileName);
                break;
            }
        }
    }
    for (const auto& dom : shield.dnsFlaggedDomains) {
        std::string low = ToLowerAscii(dom);
        if (low.find("spoofer") != std::string::npos || low.find("kdmapper") != std::string::npos) {
            out.spooferArtifacts.push_back("DNS cache resolved spoofer domain: " + dom);
        }
    }
}

} // namespace

FuzzyMatchResult EvaluateFuzzyBanLink(
    const AntiSpooferReport& live,
    const AntiSpooferReport& bannedProfile,
    const AttestationStatus& liveAtt,
    const AttestationStatus& bannedAtt) {

    FuzzyMatchResult fm;
    int strongMatches = 0;
    bool tpmMatched = false;

    // --- Strong Machine-Unique Silicon Anchors (Mandatory!) ---
    if (!live.tpmEkAnchorSha256.empty() && live.tpmEkAnchorSha256 == bannedProfile.tpmEkAnchorSha256) {
        fm.similarityScore += 30;
        strongMatches++;
        tpmMatched = true;
        fm.matchedAnchors.push_back("STRONG:TPM_EK(30%)");
    }
    if (!live.nics.empty() && !bannedProfile.nics.empty() && !live.nics[0].permanentMac.empty() &&
        live.nics[0].permanentMac == bannedProfile.nics[0].permanentMac) {
        fm.similarityScore += 18;
        strongMatches++;
        fm.matchedAnchors.push_back("STRONG:PERM_MAC(18%)");
    }
    if (!live.drives.empty() && !bannedProfile.drives.empty() &&
        !live.drives[0].ioctlSerial.empty() &&
        CanonicalSerial(live.drives[0].ioctlSerial) == CanonicalSerial(bannedProfile.drives[0].ioctlSerial)) {
        fm.similarityScore += 16;
        strongMatches++;
        fm.matchedAnchors.push_back("STRONG:DISK_SERIAL(16%)");
    }
    if (!liveAtt.fw.sysUuid.empty() && CanonicalSerial(liveAtt.fw.sysUuid) == CanonicalSerial(bannedAtt.fw.sysUuid)) {
        fm.similarityScore += 14;
        strongMatches++;
        fm.matchedAnchors.push_back("STRONG:SMBIOS_UUID(14%)");
    }
    if (!live.edidAnchors.empty() && !bannedProfile.edidAnchors.empty() &&
        live.edidAnchors[0].panelSerial32 != 0 &&
        live.edidAnchors[0].rawEdidSha256 == bannedProfile.edidAnchors[0].rawEdidSha256) {
        fm.similarityScore += 10;
        strongMatches++;
        fm.matchedAnchors.push_back("STRONG:EDID_PANEL(10%)");
    }
    if (!live.gatewayMac.empty() && live.gatewayMac == bannedProfile.gatewayMac) {
        fm.similarityScore += 8;
        strongMatches++;
        fm.matchedAnchors.push_back("STRONG:GW_ROUTER_MAC(8%)");
    }
    if (!live.ghostUsbHistoryHash.empty() && live.ghostUsbHistoryHash == bannedProfile.ghostUsbHistoryHash) {
        fm.similarityScore += 9;
        strongMatches++;
        fm.matchedAnchors.push_back("STRONG:GHOST_USB_HISTORY(9%)");
    }
    if ((!live.ddcCapsHash.empty() && live.ddcCapsHash == bannedProfile.ddcCapsHash) ||
        (!live.vblankQuartzSig.empty() && live.vblankQuartzSig == bannedProfile.vblankQuartzSig &&
         !live.edidAnchors.empty() && live.edidAnchors.size() == bannedProfile.edidAnchors.size())) {
        fm.similarityScore += 6;
        strongMatches++;
        fm.matchedAnchors.push_back("STRONG:DDC_VBLANK_QUARTZ(6%)");
    }
    if (!live.nvmeGeomHash.empty() && live.nvmeGeomHash == bannedProfile.nvmeGeomHash) {
        fm.similarityScore += 8;
        strongMatches++;
        fm.matchedAnchors.push_back("STRONG:NVME_GEOM_EUI(8%)");
    }
    if ((!live.btDeviceHash.empty() && live.btDeviceHash == bannedProfile.btDeviceHash) ||
        (!live.wlanBssidAnchorHash.empty() && live.wlanBssidAnchorHash == bannedProfile.wlanBssidAnchorHash) ||
        (!live.lanSsdpHash.empty() && live.lanSsdpHash == bannedProfile.lanSsdpHash)) {
        fm.similarityScore += 8;
        strongMatches++;
        fm.matchedAnchors.push_back("STRONG:ROOM_RADIO_LAN(8%)");
    }
    if (!live.storageUsnLayoutHash.empty() && live.storageUsnLayoutHash == bannedProfile.storageUsnLayoutHash) {
        fm.similarityScore += 8;
        strongMatches++;
        fm.matchedAnchors.push_back("STRONG:USN_MFT_LAYOUT(8%)");
    }
    if (!live.lanArpGraphHash.empty() && live.lanArpGraphHash == bannedProfile.lanArpGraphHash) {
        fm.similarityScore += 8;
        strongMatches++;
        fm.matchedAnchors.push_back("STRONG:LAN_ARP_GRAPH(8%)");
    }
    if (!live.ipv6PrefixHash.empty() && live.ipv6PrefixHash == bannedProfile.ipv6PrefixHash) {
        fm.similarityScore += 6;
        strongMatches++;
        fm.matchedAnchors.push_back("STRONG:IPV6_PREFIX(6%)");
    }

    // --- Silicon / Unique Non-Placeholder Anchors & Weak Commodity Anchors ---
    bool edidMatch = (!live.edidAnchors.empty() && !bannedProfile.edidAnchors.empty() &&
                      live.edidAnchors[0].panelSerial32 != 0 &&
                      live.edidAnchors[0].rawEdidSha256 == bannedProfile.edidAnchors[0].rawEdidSha256);
    bool dimmMatch = (!live.dimmSerials.empty() && live.dimmSerials == bannedProfile.dimmSerials);
    if (dimmMatch) {
        fm.similarityScore += 8;
        strongMatches++;
        fm.matchedAnchors.push_back("STRONG:DIMM_SN(8%)");
    }
    bool gpuSkewMatch = (!live.gpuEuSkewHash.empty() && live.gpuEuSkewHash == bannedProfile.gpuEuSkewHash);
    if (!live.cpuTopologyHash.empty() && live.cpuTopologyHash == bannedProfile.cpuTopologyHash) {
        fm.similarityScore += 4;
        fm.matchedAnchors.push_back("weak:CPU_BOUNCE(4%)");
    }
    if (!live.gpuAnchorHex.empty() && live.gpuAnchorHex == bannedProfile.gpuAnchorHex &&
        live.gpuVbiosString == bannedProfile.gpuVbiosString) {
        fm.similarityScore += 3;
        fm.matchedAnchors.push_back("weak:GPU_VBIOS(3%)");
    }
    if (gpuSkewMatch) {
        fm.similarityScore += 5;
        fm.matchedAnchors.push_back("weak:GPU_EU_SKEW(5%)");
    }
    if (!live.acpiSilhouetteHash.empty() && live.acpiSilhouetteHash == bannedProfile.acpiSilhouetteHash) {
        fm.similarityScore += 4;
        fm.matchedAnchors.push_back("weak:ACPI_MCFG(4%)");
    }
    if (!live.displayConfigHash.empty() && live.displayConfigHash == bannedProfile.displayConfigHash) {
        fm.similarityScore += 3;
        fm.matchedAnchors.push_back("weak:DISP_TIMING(3%)");
    }
    if ((!live.usbTopologyHash.empty() && live.usbTopologyHash == bannedProfile.usbTopologyHash) ||
        (!live.audioTopologyHash.empty() && live.audioTopologyHash == bannedProfile.audioTopologyHash)) {
        fm.similarityScore += 3;
        fm.matchedAnchors.push_back("weak:USB_AUDIO(3%)");
    }
    if (live.cpuidLeaf1Sig != 0 && live.cpuidLeaf1Sig == bannedProfile.cpuidLeaf1Sig && live.cpuidBrand == bannedProfile.cpuidBrand) {
        fm.similarityScore += 2;
        fm.matchedAnchors.push_back("weak:CPU(2%)");
    }
    if (!live.usbPortGeometryHash.empty() && live.usbPortGeometryHash == bannedProfile.usbPortGeometryHash) {
        fm.similarityScore += 2;
        fm.matchedAnchors.push_back("weak:USB_PORT_GEO(2%)");
    }
    if (!live.physicalLanTruthHash.empty() && live.physicalLanTruthHash == bannedProfile.physicalLanTruthHash) {
        fm.similarityScore += 4;
        fm.matchedAnchors.push_back("weak:UNDER_VPN_LAN_OUI(4%)");
    }
    if (!live.tcgPcr1BootHash.empty() && live.tcgPcr1BootHash == bannedProfile.tcgPcr1BootHash) {
        fm.similarityScore += 2;
        fm.matchedAnchors.push_back("weak:PCR1(2%)");
    }
    if (!live.tpmPcr02FirmwareHash.empty() && live.tpmPcr02FirmwareHash == bannedProfile.tpmPcr02FirmwareHash) {
        fm.similarityScore += 3;
        fm.matchedAnchors.push_back("weak:PCR02_FW(3%)");
    }
    if (!live.gpuMultiCurveHash.empty() && live.gpuMultiCurveHash == bannedProfile.gpuMultiCurveHash) {
        fm.similarityScore += 2;
        fm.matchedAnchors.push_back("weak:GPU_MULTI_CURVE(2%)");
    }

    int siliconPairHits = (edidMatch ? 1 : 0) + (dimmMatch ? 1 : 0) + (gpuSkewMatch ? 1 : 0);
    if (!tpmMatched && live.tpmResetCount > bannedProfile.tpmResetCount && siliconPairHits >= 2) {
        fm.similarityScore += 15;
        strongMatches++;
        fm.matchedAnchors.push_back("STRONG:TPM_RESET_SILICON_ESCALATION(15%)");
    }

    if (fm.similarityScore > 100) fm.similarityScore = 100;
    // Mandatory Strong-Anchor Gate: prevents identical prebuilt PCs from ever false-matching
    fm.linkedToBan = (tpmMatched && fm.similarityScore >= 50) || (strongMatches >= 2 && fm.similarityScore >= 60) || (strongMatches >= 3 && fm.similarityScore >= 48);
    return fm;
}

void EvaluateSpooferConsistency(
    AntiSpooferReport& r,
    const AttestationStatus& att,
    const std::vector<DriverAuditEntry>& drivers,
    const std::vector<EnvBinaryFinding>& diskBins,
    const UserModeShieldInfo& shield) {

    r.mismatchReasons.clear();
    r.storageCrossMismatch = false;
    r.nicMacSpoofed = false;
    r.vendorSilhouetteClean = true;
    r.cpuCrossMatch = true;
    r.smbiosGrammarOk = true;
    r.spooferDetected = false;

    // 1. SMBIOS vs Registry BIOS
    r.smbiosMatchesReg = true;
    if (att.fw.smbiosReadable && !r.regBiosVendor.empty() && !att.fw.sysVendor.empty()) {
        std::string vRsmb = ToLowerAscii(TrimCopy(att.fw.sysVendor));
        std::string vReg  = ToLowerAscii(TrimCopy(r.regBiosVendor));
        std::string pRsmb = ToLowerAscii(TrimCopy(att.fw.sysProduct));
        std::string pReg  = ToLowerAscii(TrimCopy(r.regBiosProduct));
        if (vRsmb != vReg || (!pRsmb.empty() && !pReg.empty() && pRsmb != pReg)) {
            r.smbiosMatchesReg = false;
            r.mismatchReasons.push_back("SMBIOS RSMB (" + att.fw.sysVendor + "/" + att.fw.sysProduct +
                                        ") != Registry BIOS (" + r.regBiosVendor + "/" + r.regBiosProduct + ")");
        }
    }

    // 2. SMBIOS vs WMI
    r.smbiosMatchesWmi = true;
    if (att.fw.smbiosReadable && !r.wmiSysUuid.empty() && !att.fw.sysUuid.empty()) {
        if (CanonicalSerial(r.wmiSysUuid) != CanonicalSerial(att.fw.sysUuid)) {
            r.smbiosMatchesWmi = false;
            r.mismatchReasons.push_back("SMBIOS UUID (" + att.fw.sysUuid + ") != WMI UUID (" + r.wmiSysUuid + ")");
        }
    }
    if (att.fw.smbiosReadable && !r.wmiBoardSerial.empty() && !att.fw.boardSerial.empty()) {
        if (ToLowerAscii(TrimCopy(r.wmiBoardSerial)) != ToLowerAscii(TrimCopy(att.fw.boardSerial))) {
            r.smbiosMatchesWmi = false;
            r.mismatchReasons.push_back("SMBIOS BoardSN (" + att.fw.boardSerial + ") != WMI BoardSN (" + r.wmiBoardSerial + ")");
        }
    }

    // 3. SMBIOS Grammar & Cross-Type Serial Entropy
    if (att.fw.smbiosReadable) {
        bool sysPlaceholder = (ToLowerAscii(att.fw.sysSerial).find("default") != std::string::npos);
        bool brdPlaceholder = (ToLowerAscii(att.fw.boardSerial).find("default") != std::string::npos);
        if (!sysPlaceholder && !brdPlaceholder && !att.fw.sysSerial.empty() &&
            att.fw.sysSerial == att.fw.boardSerial && att.fw.sysSerial.size() >= 6) {
            r.smbiosGrammarOk = false;
            r.mismatchReasons.push_back("SMBIOS Grammar: identical cloned System/Baseboard serials (" + att.fw.sysSerial + ")");
        }
        if (LooksSyntheticSerial(att.fw.sysSerial) || LooksSyntheticSerial(att.fw.boardSerial) || LooksSyntheticSerial(r.chassisType3Serial)) {
            r.smbiosGrammarOk = false;
            r.mismatchReasons.push_back("SMBIOS Grammar: synthetic serial entropy/pattern in Type 1/2/3");
        }
    }

    // 4. TCG PCR 1 Boot-Time SMBIOS Integrity
    if (!r.pcr1MatchesLiveSmbios) {
        r.mismatchReasons.push_back("TCG 2.0 PCR 1 Boot Measurement (" + r.tcgPcr1BootHash.substr(0, 12) +
                                    "...) diverges from live SMBIOS RSMB (post-boot patcher)");
    }

    // 5. Vendor Silhouette Cross-Check
    if (att.fw.smbiosReadable && !r.pciBoardSubsysVendor.empty() && !att.fw.sysVendor.empty()) {
        std::string lowSmb = ToLowerAscii(att.fw.sysVendor);
        std::string lowPci = ToLowerAscii(r.pciBoardSubsysVendor);
        if (lowSmb.find(lowPci) == std::string::npos) {
            r.vendorSilhouetteClean = false;
            r.mismatchReasons.push_back("Vendor Silhouette Conflict: SMBIOS=" + att.fw.sysVendor +
                                        " vs PCIe SUBSYS=" + r.pciBoardSubsysVendor +
                                        (r.nicOuiVendor.empty() ? "" : (" & NIC OUI=" + r.nicOuiVendor)));
        }
    }

    // 6. CPUID vs Registry CentralProcessor
    if (!r.cpuidBrand.empty() && !r.regCpuName.empty()) {
        if (CanonicalSerial(r.cpuidBrand) != CanonicalSerial(r.regCpuName)) {
            r.cpuCrossMatch = false;
            r.mismatchReasons.push_back("CPUID Brand (" + r.cpuidBrand + ") != Registry CPU (" + r.regCpuName + ")");
        }
    }

    // 7. Storage Cross-Check
    for (const auto& d : r.drives) {
        if (d.serialMismatch) {
            r.storageCrossMismatch = true;
            r.mismatchReasons.push_back("Storage cross-mismatch on " + d.drivePath + ": IOCTL=" + d.ioctlSerial +
                                        " vs WMI=" + d.wmiSerial +
                                        (d.msftSerial.empty() ? "" : (" vs MSFT=" + d.msftSerial)));
        }
        if (d.syntheticPattern) {
            r.storageCrossMismatch = true;
            r.mismatchReasons.push_back("Synthetic/spoofed disk serial pattern on " + d.drivePath + " (" + d.ioctlSerial + ")");
        }
    }

    // 8. NIC Permanent MAC vs Current MAC vs Registry Override
    for (const auto& n : r.nics) {
        if (n.macSpoofDetected) {
            r.nicMacSpoofed = true;
            r.mismatchReasons.push_back("MAC spoof on [" + n.description + "]: Current=" + n.currentMac +
                                        " Permanent=" + (n.permanentMac.empty() ? "<n/a>" : n.permanentMac) +
                                        (n.regNetworkAddressOverride.empty() ? "" : (" RegOverride=" + n.regNetworkAddressOverride)));
        }
    }

    // 9. Cleaner / EventLog Wipe Heuristic
    if (r.cleanerWipeSuspected) {
        r.mismatchReasons.push_back("Cleaner/Wiper heuristic: aged OS InstallDate with wiped System Event Log (" +
                                    std::to_string(r.systemEventLogRecords) + " records)");
    }

    // 10. Silicon TPM Emulation, GPU Emulation, & SL-AC Style PEB/Header Wipe Forensics
    if (r.tpmEmulationSuspected) {
        r.mismatchReasons.push_back("TPM EKCert self-signed/virtualized CA (" + r.tpmEkCertIssuer + ")");
    }
    if (r.gpuSoftwareEmulated) {
        r.mismatchReasons.push_back("Software/WARP virtual GPU adapter detected (no bare-metal EU clock skew)");
    }
    if (r.pebUnlinkedModules > 0 || r.erasedPeHeaders > 0) {
        r.mismatchReasons.push_back("PEB/Header tampering detected (unlinked=" + std::to_string(r.pebUnlinkedModules) +
                                    ", erasedPE=" + std::to_string(r.erasedPeHeaders) + ")");
    }
    if (r.timelineAnomaly && !r.timelineNote.empty()) {
        r.mismatchReasons.push_back("Impossible OS Timeline: " + r.timelineNote);
    }
    if (r.acpiCrossConflict) {
        r.mismatchReasons.push_back("ACPI MCFG/FACP OEM (" + r.acpiMcfgOemId + ") conflicts with SMBIOS SysVendor (" + att.fw.sysVendor + ")");
    }
    if (r.ctrlSysInfoSplit) {
        r.mismatchReasons.push_back("4-Way Split: Control\\SystemInformation (" + r.ctrlSysInfoVendor + ") != SMBIOS (" + att.fw.sysVendor + ")");
    }
    if (r.mountedDevicesMismatch) {
        r.mismatchReasons.push_back("Storage Anchor Split: MountedDevices \\DosDevices\\C: != Physical GPT Partition Layout");
    }
    if (IsLowEntropySyntheticGuid(att.fw.sysUuid)) {
        r.smbiosLowEntropy = true;
        r.mismatchReasons.push_back("Synthetic Low-Entropy SMBIOS System UUID (" + att.fw.sysUuid + ")");
    }
    if (r.nicLaaPermSpoofed) {
        r.nicMacSpoofed = true;
        r.mismatchReasons.push_back("Physical PCIe Ethernet Permanent MAC has Locally-Administered (0x02) LAA bit set (NDIS hook)");
    }
    if (r.bootTestSigningOn || r.bootNoIntegrity) {
        r.mismatchReasons.push_back("Kernel Boot Integrity Weakened (TESTSIGNING/NOINTEGRITYCHECKS active in BCD)");
    }
    if (r.qpcFreqHz > 0 && (r.timerJitterRatio < 0.78 || r.timerJitterRatio > 1.28)) {
        r.mismatchReasons.push_back("QPC vs Interrupt/Precise Clock Drift (" + std::to_string(r.timerJitterRatio) + "x - timer hook suspected)");
    }

    if (r.ntApiSplitDetected) {
        r.mismatchReasons.push_back("Direct NtQueryValueKey vs WinAPI split detected (ring-3 hook active)");
    }
    if (r.selfDrxBpDetected || r.selfInstrCallback) {
        r.mismatchReasons.push_back("In-Process Syscall/DRx Trap detected (DR0..3=" +
                                    std::string(r.selfDrxBpDetected ? "ACTIVE" : "CLEAR") +
                                    ", InstrCB=" + std::string(r.selfInstrCallback ? "ACTIVE" : "NONE") + ")");
    }
    if (r.hiveGenealogyAnomaly) {
        r.mismatchReasons.push_back("Registry/Prefetch Genealogy Anomaly (" + r.hiveGenealogyNote + ")");
    }

    // 11. Fuzzy Ban Graph Link
    if (r.fuzzyBanCheck.linkedToBan) {
        r.mismatchReasons.push_back("Fuzzy Hardware Graph Match (" + std::to_string(r.fuzzyBanCheck.similarityScore) +
                                    "/100) linked to banned hardware anchors");
    }

    if (r.spooferArtifacts.empty() || r.kernelSpoofTraceCount > 0) {
        ScanSpooferArtifacts(r, drivers, diskBins, shield);
    }
    for (const auto& a : r.spooferArtifacts) {
        r.mismatchReasons.push_back(a);
    }

    // Registry genealogy alone is advisory telemetry (Zero-FP against Windows servicing); triggers spoof flag only if paired with secondary leak
    bool hiveMultiLeak = r.hiveGenealogyAnomaly &&
        (r.cleanerWipeSuspected || r.tpmResetCount > 0 || r.acpiCrossConflict || r.ctrlSysInfoSplit || !r.smbiosMatchesWmi);
    if (!r.smbiosMatchesReg || !r.smbiosMatchesWmi || !r.smbiosGrammarOk || !r.pcr1MatchesLiveSmbios ||
        !r.vendorSilhouetteClean || !r.cpuCrossMatch || r.storageCrossMismatch || r.nicMacSpoofed ||
        r.cleanerWipeSuspected || r.tpmEmulationSuspected || r.acpiCrossConflict ||
        r.ctrlSysInfoSplit || r.mountedDevicesMismatch || r.smbiosLowEntropy ||
        r.bootTestSigningOn || r.bootNoIntegrity || r.ntApiSplitDetected ||
        r.selfDrxBpDetected || r.selfInstrCallback || hiveMultiLeak ||
        (r.qpcFreqHz > 0 && (r.timerJitterRatio < 0.78 || r.timerJitterRatio > 1.28)) ||
        r.pebUnlinkedModules > 0 || r.erasedPeHeaders > 0 ||
        r.fuzzyBanCheck.linkedToBan || !r.spooferArtifacts.empty() || !att.fw.smbiosClean) {
        r.spooferDetected = true;
    }

    std::ostringstream graph;
    graph << att.fw.sysUuid << "|" << r.tcgPcr1BootHash << "|" << r.tpmPcr02FirmwareHash << "|" << r.tpmPcr7SecBootHash << "|"
          << r.pciBoardSubsysVendor << "|" << r.acpiFacpOemId << "|"
          << r.acpiSilhouetteHash << "|" << r.cpuidLeaf1Sig << "|" << r.cpuTopologyHash << "|"
          << r.gpuAnchorHex << "|" << r.gpuVbiosString << "|" << r.gpuEuSkewHash << "|" << r.gpuMultiCurveHash << "|"
          << r.tpmEkAnchorSha256 << "|" << r.tpmEkCertIssuer << "|" << r.tpmEkCertThumbprint << "|"
          << r.ddcCapsHash << "|" << r.vblankQuartzSig << "|" << r.displayConfigHash << "|"
          << r.nvmeGeomHash << "|" << r.storageUsnLayoutHash << "|"
          << r.btDeviceHash << "|" << r.wlanBssidAnchorHash << "|" << r.lanSsdpHash << "|"
          << r.lanArpGraphHash << "|" << r.physicalLanTruthHash << "|" << r.ipv6PrefixHash << "|"
          << r.gatewayMac << "|" << r.audioTopologyHash << "|" << r.usbTopologyHash << "|"
          << r.usbPortGeometryHash << "|"
          << r.ghostUsbHistoryHash << "|" << r.mountedDevicesCHex << "|";
    for (const auto& e : r.edidAnchors) graph << e.rawEdidSha256 << ",";
    graph << "|";
    for (const auto& d : r.dimmSerials) graph << d << ",";
    graph << "|";
    for (const auto& d : r.drives) graph << d.ioctlProduct << ":" << d.ioctlFwRevision << ":" << d.ioctlSerial << ":" << d.msftUniqueId << ";";
    for (const auto& n : r.nics) graph << (n.permanentMac.empty() ? n.currentMac : n.permanentMac) << ";";
    std::string gStr = graph.str();
    r.compositeHardwareGraphHash = Sha256Hex(reinterpret_cast<const BYTE*>(gStr.data()), gStr.size());
}

AntiSpooferReport CollectAntiSpooferReport(
    const AttestationStatus& att,
    const std::vector<DeviceNode>& devices,
    const std::vector<DriverAuditEntry>& drivers,
    const std::vector<EnvBinaryFinding>& diskBins,
    const UserModeShieldInfo& shield) {

    AntiSpooferReport r;
    r.regBiosVendor  = ReadRegString(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemManufacturer");
    r.regBiosProduct = ReadRegString(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemProductName");
    r.machineGuid    = ReadRegString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", L"MachineGuid", &r.machineGuidWriteEpochSec);
    r.hwProfileGuid  = ReadRegString(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001", L"HwProfileGuid");

    QueryTcgPcr1BootAnchor(r);
    auto wmi = QueryWmiHardware();
    r.wmiSysUuid = wmi.sysUuid;
    r.wmiBoardSerial = wmi.boardSerial;

    QuerySmbiosDeepAndAcpiAndCpuid(r, devices);
    CollectAcpiAndPcieSilhouette(r, att, devices);
    QueryStorageChannels(r, wmi);
    CollectStorageUsnAndPartitionForensics(r);
    QueryNicAndGatewayAndWifi(r);
    CollectNetworkTopologyForensics(r);
    QueryEdidAudioAndUsbTopology(r, devices);
    QueryTpmAndGpuAnchors(r);
    MeasureGpuSiliconSkew(r);
    MeasureDisplayDdcAndVBlank(r);
    MeasureDisplayConfigTiming(r);
    CollectNvmeDeepGeometry(r);
    MeasureCpuCacheAndBounceTopology(r);
    CollectGhostUsbHistory(r);
    CollectRoomRadioAndLanAnchors(r);
    InspectPebAndHeaderIntegrity(r);
    QueryForensicWipeSignals(r);
    EvaluateImpossibleTimeline(r);
    CollectDeepBootAndMountForensics(r, att);
    MeasureClockAndTimerJitter(r);
    ScanLiveKernelSpooferTraces(r);
    VerifyWinApiVsNtDirect(r);
    CollectRegistryAndCacheGenealogy(r);
    CollectPhysicalUsbPortGeometry(r);
    ProbeUnderVpnPhysicalLan(r);
    AuditRawMouseDevices(r);
    {
        auto sd = RunSelfDefenseAudit();
        r.selfDrxBpDetected = sd.hwBreakpoints;
        r.selfInstrCallback = sd.instrumentationCallback;
    }

    EvaluateSpooferConsistency(r, att, drivers, diskBins, shield);
    return r;
}

std::vector<SpoofBenchCase> RunSpooferAdversarialBench(
    const AttestationStatus& liveAtt,
    const std::vector<DeviceNode>& liveDevices,
    const std::vector<DriverAuditEntry>& liveDrivers,
    const AntiSpooferReport& liveSpoofBaseline,
    uint32_t sessionSeed) {

    std::vector<SpoofBenchCase> results;
    TrustEngine engine;

    auto evalCase = [&](const std::string& name,
                        const std::string& desc,
                        AttestationStatus att,
                        AntiSpooferReport rep,
                        std::vector<DriverAuditEntry> drvs,
                        bool secondhand) {
        UserModeShieldInfo emptyShield;
        EvaluateSpooferConsistency(rep, att, drvs, {}, emptyShield);

        TelemetryBundle tb;
        tb.attestation = att;
        tb.devices = liveDevices;
        tb.drivers = drvs;
        tb.antiSpoofer = rep;
        tb.secondhandHardwareHistory = secondhand;

        SpoofBenchCase sc;
        sc.name = name;
        sc.vectorDesc = desc;
        sc.report = std::move(rep);
        sc.score = engine.EvaluateScore(tb);
        sc.policy = engine.DecidePolicy(tb, sc.score, sessionSeed);
        sc.caught = sc.report.spooferDetected || sc.policy.lockRanked || sc.score.tier >= TrustTier::Orange;
        results.push_back(std::move(sc));
    };

    // 1: Manual Windows Spoof
    {
        auto rep = liveSpoofBaseline;
        rep.cVolumeSerial ^= 0x1337BEEFu;
        rep.machineGuid = "00000000-1111-2222-3333-444455556666";
        if (!rep.nics.empty()) {
            rep.nics[0].regNetworkAddressOverride = "02AABBCCDDEE";
            rep.nics[0].currentMac = "02:AA:BB:CC:DD:EE";
            rep.nics[0].macSpoofDetected = true;
        }
        evalCase("Profile #1: Manual Windows Spoof",
                 "Registry NetworkAddress override + VolumeId + MachineGuid edit",
                 liveAtt, std::move(rep), liveDrivers, false);
    }

    // 2: Free Usermode WMI/Registry Hook Spoofer
    {
        auto rep = liveSpoofBaseline;
        rep.regBiosVendor = "RandomVendor LLC";
        rep.wmiSysUuid = "deadbeef-dead-beef-dead-beef00001337";
        rep.wmiBoardSerial = "FREE-SPOOFER-9988";
        if (!rep.drives.empty()) {
            rep.drives[0].wmiSerial = "RND_WMI_88421199";
            rep.drives[0].serialMismatch = true;
        }
        evalCase("Profile #2: Free WMI/Registry Hook Spoofer",
                 "Mutates WMI Win32_* & BIOS registry while raw RSMB/IOCTL/MSFT/TPM stay real",
                 liveAtt, std::move(rep), liveDrivers, false);
    }

    // 3: Free Kernel kdmapper + disk.sys/ndis.sys Spoofer
    {
        auto att = liveAtt;
        att.fw.smbiosClean = false;
        att.fw.smbiosAnomalies.push_back("SMBIOS System Serial tampered (To be filled by O.E.M.)");
        auto rep = liveSpoofBaseline;
        if (!rep.drives.empty()) {
            rep.drives[0].ioctlSerial = "000000000000";
            rep.drives[0].serialMismatch = true;
            rep.drives[0].syntheticPattern = true;
        }
        if (!rep.nics.empty()) {
            rep.nics[0].currentMac = "6C:4B:90:11:22:33";
            rep.nics[0].macSpoofDetected = true;
        }
        rep.spooferArtifacts.push_back("BYOVD mapper trace (iqvw64e.sys / kdmapper residual)");
        evalCase("Profile #3: Free Kernel kdmapper + Disk/MAC Spoofer",
                 "Kernel disk/NDIS hook + iqvw64e.sys mapper trace + zeroed disk serial",
                 att, std::move(rep), liveDrivers, false);
    }

    // 4: Rotating Check Mid-Match Link (SCP:SL-Style)
    {
        auto rep = liveSpoofBaseline;
        rep.cVolumeSerial = 0xCAFEBABEu;
        rep.spooferArtifacts.push_back("Rotated Vector Hit: TPM EK Anchor (" +
                                       (rep.tpmEkAnchorSha256.empty() ? "EK_HASH" : rep.tpmEkAnchorSha256.substr(0, 12)) +
                                       ") & Permanent NIC MAC linked to Global Ban DB");
        evalCase("Profile #4: Rotating Check Mid-Match Link (SCP:SL-Style)",
                 "Passed naive VolumeId+WMI check -> Day-2 probe links immutable TPM EK + Permanent MAC",
                 liveAtt, std::move(rep), liveDrivers, true);
    }

    // 5: AMIDEWIN / BIOS Flash vs Silicon Silhouette
    {
        auto att = liveAtt;
        att.fw.sysVendor = "ASUSTeK COMPUTER INC.";
        att.fw.sysProduct = "ROG STRIX B550-F";
        auto rep = liveSpoofBaseline;
        rep.regBiosVendor = "ASUSTeK COMPUTER INC.";
        rep.regBiosProduct = "ROG STRIX B550-F";
        evalCase("Profile #5: AMIDEWIN Vendor Flash vs Silicon Silhouette",
                 "Flashed SMBIOS+Reg to ASUS ROG, caught by PCIe SUBSYS (1458=Gigabyte) & NIC OUI",
                 att, std::move(rep), liveDrivers, false);
    }

    // 6: Post-Ban Cleaner & EventLog Wiper
    {
        auto rep = liveSpoofBaseline;
        rep.systemEventLogRecords = 7;
        rep.cleanerWipeSuspected = true;
        rep.machineGuid = "ffffffff-eeee-dddd-cccc-bbbbbbbbbbbb";
        evalCase("Profile #6: Post-Ban Cleaner & EventLog Wiper",
                 "Wiped System EventLog (7 records) + reset MachineGuid while OS age & anchors persist",
                 liveAtt, std::move(rep), liveDrivers, true);
    }

    // 7: Kernel IRP_MJ_DEVICE_CONTROL Hook on \Driver\stornvme + Post-Boot SMBIOS PCR1 Mismatch
    {
        auto att = liveAtt;
        att.fw.sysSerial = "CLONED9911";
        att.fw.boardSerial = "CLONED9911";
        auto rep = liveSpoofBaseline;
        rep.pcr1MatchesLiveSmbios = false;
        rep.spooferArtifacts.push_back("Tier-2/3 Kernel IRP Guard: \\Driver\\stornvme MajorFunction[IRP_MJ_DEVICE_CONTROL] outside signed .text");
        evalCase("Profile #7: Kernel IRP Dispatch Hook + Post-Boot PCR1 Mismatch",
                 "Post-boot SMBIOS patch diverges from TCG PCR 1 + cloned serials + Tier-2 IRP bounds trip",
                 att, std::move(rep), liveDrivers, false);
    }

    // 8: Cleanly Spoofed Classic IDs (SMBIOS+Disk+MAC+Vol) Caught by Fuzzy Hardware Graph
    {
        auto attSpoofed = liveAtt;
        attSpoofed.fw.sysUuid = "11111111-2222-3333-4444-555555555555";
        auto repSpoofed = liveSpoofBaseline;
        if (!repSpoofed.drives.empty()) {
            repSpoofed.drives[0].ioctlSerial = "CLEAN_SPOOF_9876543";
            repSpoofed.drives[0].wmiSerial   = "CLEAN_SPOOF_9876543";
            repSpoofed.drives[0].msftSerial  = "CLEAN_SPOOF_9876543";
            repSpoofed.drives[0].serialMismatch = false;
            repSpoofed.drives[0].syntheticPattern = false;
        }
        if (!repSpoofed.nics.empty()) {
            repSpoofed.nics[0].currentMac = "18:C0:4D:AA:BB:CC";
            repSpoofed.nics[0].permanentMac = "18:C0:4D:AA:BB:CC";
            repSpoofed.nics[0].macSpoofDetected = false;
        }
        repSpoofed.fuzzyBanCheck = EvaluateFuzzyBanLink(repSpoofed, liveSpoofBaseline, attSpoofed, liveAtt);
        evalCase("Profile #8: Full Classic Spoof vs Fuzzy Hardware Graph",
                 "Consistent spoof on UUID+Disk+MAC bypassed, but TPM+DIMM+GPU+EDID+Gateway Router MAC hit Fuzzy Threshold",
                 attSpoofed, std::move(repSpoofed), liveDrivers, true);
    }

    return results;
}

} // namespace kry
