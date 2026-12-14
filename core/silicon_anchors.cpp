#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "silicon_anchors.hpp"
#include "kry_crypto.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <Windows.h>
#include <winsvc.h>
#include "kry_obf_strings.hpp"
#include <winioctl.h>
#include <Psapi.h>
#include <wincrypt.h>
#include <d3d11.h>
#include <d3dcompiler.h>
#include <dxgi.h>
#include <SetupAPI.h>
#include <physicalmonitorenumerationapi.h>
#include <lowlevelmonitorconfigurationapi.h>
#include <wlanapi.h>
#include <intrin.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cmath>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace kry {

namespace {

std::string WideToUtf8Local(const std::wstring& w) {
    if (w.empty()) return {};
    int sz = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (sz <= 0) return {};
    std::string out(sz, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), out.data(), sz, nullptr, nullptr);
    return out;
}

std::string ToLowerLocal(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

} // namespace

void EvaluateImpossibleTimeline(AntiSpooferReport& out) {
    // Parse earliest [Boot Session: YYYY/MM/DD ...] entry from C:\Windows\INF\setupapi.dev.log
    std::ifstream ifs("C:\\Windows\\INF\\setupapi.dev.log");
    if (ifs.is_open()) {
        std::string line;
        for (int n = 0; n < 40 && std::getline(ifs, line); ++n) {
            auto pos = line.find("[Boot Session:");
            if (pos != std::string::npos) {
                int y = 0, m = 0, d = 0;
                if (sscanf_s(line.c_str() + pos, "[Boot Session: %d/%d/%d", &y, &m, &d) == 3 &&
                    y >= 2015 && y <= 2035 && m >= 1 && m <= 12 && d >= 1 && d <= 31) {
                    std::tm tmv{};
                    tmv.tm_year = y - 1900;
                    tmv.tm_mon  = m - 1;
                    tmv.tm_mday = d;
                    time_t ep = _mkgmtime(&tmv);
                    if (ep > 0) out.setupApiFirstEpoch = static_cast<uint64_t>(ep);
                    break;
                }
            }
        }
    }

    // Check impossible chronological divergence across OS artifacts:
    //  1) MachineGuid written very recently while OS InstallDate is >30d old
    //  2) setupapi.dev.log hardware install history > 30d earlier than claimed InstallDate (partial cleaner/clone)
    if (out.osInstallEpochSec > 0 && out.machineGuidWriteEpochSec > out.osInstallEpochSec + 30ULL * 86400ULL) {
        out.timelineAnomaly = true;
        out.timelineNote = "MachineGuid timestamp refreshed >30d after OS InstallDate (identity reset)";
    } else if (out.osInstallEpochSec > 0 && out.setupApiFirstEpoch > 0 &&
               out.setupApiFirstEpoch + 30ULL * 86400ULL < out.osInstallEpochSec) {
        out.timelineAnomaly = true;
        out.timelineNote = "setupapi.dev.log predates claimed OS InstallDate by >30d";
    } else if (out.systemEventLogRecords > 0 && out.systemEventLogRecords < 25 && out.maxSmartHours > 500) {
        out.timelineAnomaly = true;
        out.timelineNote = "Wiped System EventLog (<25 records) vs aged NVMe SMART (" + std::to_string(out.maxSmartHours) + " hrs)";
    }
}

void CollectAcpiAndPcieSilhouette(AntiSpooferReport& out, const AttestationStatus& att, const std::vector<DeviceNode>& devices) {
    std::ostringstream acpiSig;
    auto readAcpiHdr = [&](const char* sig4, std::string& oemOut) {
        UINT acpiSz = EnumSystemFirmwareTables('ACPI', nullptr, 0);
        if (acpiSz < 4 || acpiSz >= 64 * 1024) return;
        std::vector<uint8_t> ids(acpiSz);
        if (EnumSystemFirmwareTables('ACPI', ids.data(), acpiSz) != acpiSz) return;
        for (UINT off = 0; off + 4 <= acpiSz; off += 4) {
            if (std::memcmp(ids.data() + off, sig4, 4) == 0) {
                uint32_t tblId = *reinterpret_cast<const uint32_t*>(ids.data() + off);
                UINT tsz = GetSystemFirmwareTable('ACPI', tblId, nullptr, 0);
                if (tsz >= 36 && tsz < 131072) {
                    std::vector<uint8_t> tb(tsz);
                    if (GetSystemFirmwareTable('ACPI', tblId, tb.data(), tsz) == tsz) {
                        char oem[7]{}, oemTbl[9]{};
                        std::memcpy(oem, tb.data() + 10, 6);
                        std::memcpy(oemTbl, tb.data() + 16, 8);
                        oemOut = oem;
                        while (!oemOut.empty() && oemOut.back() == ' ') oemOut.pop_back();
                        std::string tblS(oemTbl);
                        while (!tblS.empty() && tblS.back() == ' ') tblS.pop_back();
                        uint32_t rev = *reinterpret_cast<const uint32_t*>(tb.data() + 24);
                        acpiSig << sig4 << ":" << oemOut << ":" << tblS << ":" << rev << ":" << tsz << "|";
                    }
                }
                break;
            }
        }
    };

    std::string facpOem, mcfgOem, tpm2Oem;
    readAcpiHdr("FACP", facpOem);
    readAcpiHdr("MCFG", mcfgOem);
    readAcpiHdr("TPM2", tpm2Oem);
    out.acpiMcfgOemId = !mcfgOem.empty() ? mcfgOem : facpOem;

    std::vector<std::string> pciTokens;
    for (const auto& d : devices) {
        if (d.category != "PCIe" || d.hardwareId.empty()) continue;
        pciTokens.push_back(ToLowerLocal(d.hardwareId));
    }
    std::sort(pciTokens.begin(), pciTokens.end());
    for (size_t i = 0; i < (std::min<size_t>)(pciTokens.size(), 16); ++i) {
        acpiSig << pciTokens[i] << ";";
    }
    std::string rawSig = acpiSig.str();
    if (!rawSig.empty()) {
        out.acpiSilhouetteHash = Sha256HexStr(rawSig).substr(0, 24);
    }

    // Check genuine non-generic ACPI/MCFG OEM vs SMBIOS vendor (defeats AMIDEWIN/post-boot RSMB spoofers)
    auto matchKnownVendor = [](const std::string& oemStr) -> std::string {
        std::string lo = ToLowerLocal(oemStr);
        if (lo.find("gbt") != std::string::npos || lo.find("gigaby") != std::string::npos) return "gigabyte";
        if (lo.find("asus") != std::string::npos) return "asus";
        if (lo.find("msi") != std::string::npos || lo.find("micro-") != std::string::npos) return "msi";
        if (lo.find("asrock") != std::string::npos) return "asrock";
        if (lo.find("dell") != std::string::npos) return "dell";
        if (lo.find("lenovo") != std::string::npos) return "lenovo";
        if (lo.find("hp ") != std::string::npos || lo == "hpqoem") return "hp";
        return {};
    };
    std::string acpiBrand = matchKnownVendor(mcfgOem + " " + facpOem);
    if (!acpiBrand.empty() && att.fw.smbiosReadable && !att.fw.sysVendor.empty()) {
        std::string smbLow = ToLowerLocal(att.fw.sysVendor);
        if (smbLow.find(acpiBrand) == std::string::npos) {
            out.acpiCrossConflict = true;
        }
    }
}

void CollectStorageUsnAndPartitionForensics(AntiSpooferReport& out) {
    // 1. Optional FSCTL_QUERY_USN_JOURNAL (works when elevated)
    HANDLE hVol = CreateFileW(L"\\\\.\\C:", GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING, 0, nullptr);
    if (hVol != INVALID_HANDLE_VALUE) {
        USN_JOURNAL_DATA_V0 usn{};
        DWORD bytes = 0;
        if (DeviceIoControl(hVol, FSCTL_QUERY_USN_JOURNAL, nullptr, 0, &usn, sizeof(usn), &bytes, nullptr)) {
            out.usnQueried = true;
            out.usnJournalId = usn.UsnJournalID;
        }
        CloseHandle(hVol);
    }

    // 2. Unprivileged NTFS MFT File Index + 100ns Creation Timestamps of immutable OS files
    // (Survives VolumeID spoofers, IOCTL hooks, and registry edits without admin privileges!)
    std::ostringstream ss;
    if (out.usnQueried && out.usnJournalId != 0) {
        ss << "USN=" << std::hex << out.usnJournalId << std::dec << "|";
    }
    static const wchar_t* kMftFiles[3] = {
        L"C:\\Windows\\System32\\config\\SYSTEM",
        L"C:\\Windows\\System32\\config\\SOFTWARE",
        L"C:\\Windows\\INF\\setupapi.dev.log"
    };
    int mftHits = 0;
    for (const wchar_t* fpath : kMftFiles) {
        HANDLE hf = CreateFileW(fpath, FILE_READ_ATTRIBUTES,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                nullptr, OPEN_EXISTING, 0, nullptr);
        if (hf == INVALID_HANDLE_VALUE) continue;
        BY_HANDLE_FILE_INFORMATION bfi{};
        if (GetFileInformationByHandle(hf, &bfi)) {
            mftHits++;
            ss << std::hex
               << bfi.nFileIndexHigh << ":" << bfi.nFileIndexLow << "@"
               << bfi.ftCreationTime.dwHighDateTime << ":" << bfi.ftCreationTime.dwLowDateTime << "|";
        }
        CloseHandle(hf);
    }
    if (mftHits > 0 || (out.usnQueried && out.usnJournalId != 0)) {
        out.storageUsnLayoutHash = Sha256HexStr(ss.str()).substr(0, 24);
    }
}

void CollectNetworkTopologyForensics(AntiSpooferReport& out) {
    WSADATA wsa{};
    bool wsaInit = (WSAStartup(MAKEWORD(2, 2), &wsa) == 0);

    // 1. Local LAN ARP Neighbor MAC Table (GetIpNetTable2) - detects same LAN even with MAC spoof / router spoof
    PMIB_IPNET_TABLE2 pNetTbl = nullptr;
    if (GetIpNetTable2(AF_UNSPEC, &pNetTbl) == NO_ERROR && pNetTbl) {
        std::set<std::string> neighborMacs;
        for (ULONG i = 0; i < pNetTbl->NumEntries; ++i) {
            const auto& row = pNetTbl->Table[i];
            if (row.PhysicalAddressLength != 6) continue;
            if (row.State != NlnsReachable && row.State != NlnsStale && row.State != NlnsPermanent) continue;
            const BYTE* m = row.PhysicalAddress;
            // Skip zero, broadcast, and IPv4/IPv6 multicast L2 addresses
            if ((m[0] == 0 && m[1] == 0 && m[2] == 0 && m[3] == 0 && m[4] == 0 && m[5] == 0) ||
                (m[0] == 0xFF && m[1] == 0xFF && m[2] == 0xFF && m[3] == 0xFF && m[4] == 0xFF && m[5] == 0xFF) ||
                (m[0] & 0x01) != 0) {
                continue;
            }
            std::ostringstream mac;
            mac << std::hex << std::setfill('0');
            for (int k = 0; k < 6; ++k) {
                if (k) mac << ":";
                mac << std::setw(2) << static_cast<unsigned>(m[k]);
            }
            neighborMacs.insert(mac.str());
        }
        FreeMibTable(pNetTbl);
        out.lanArpCount = static_cast<int>(neighborMacs.size());
        if (!neighborMacs.empty()) {
            std::string j;
            for (const auto& s : neighborMacs) j += s + ";";
            out.lanArpGraphHash = Sha256HexStr(j).substr(0, 24);
        }
    }

    // 2. Non-link-local IPv6 /64 prefix topology
    ULONG bufLen = 16384;
    std::vector<BYTE> aaBuf(bufLen);
    PIP_ADAPTER_ADDRESSES pAddrs = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(aaBuf.data());
    if (GetAdaptersAddresses(AF_INET6, GAA_FLAG_INCLUDE_PREFIX, nullptr, pAddrs, &bufLen) == ERROR_BUFFER_OVERFLOW) {
        aaBuf.resize(bufLen);
        pAddrs = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(aaBuf.data());
    }
    if (GetAdaptersAddresses(AF_INET6, GAA_FLAG_INCLUDE_PREFIX, nullptr, pAddrs, &bufLen) == ERROR_SUCCESS) {
        std::set<std::string> v6Prefixes;
        for (auto cur = pAddrs; cur; cur = cur->Next) {
            if (cur->OperStatus != IfOperStatusUp || cur->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
            for (auto u = cur->FirstUnicastAddress; u; u = u->Next) {
                if (!u->Address.lpSockaddr || u->Address.lpSockaddr->sa_family != AF_INET6) continue;
                const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(u->Address.lpSockaddr);
                const BYTE* b = sin6->sin6_addr.s6_addr;
                // Skip loopback (::1) and link-local (fe80::/10); keep global (2000::/3) or ULA (fc00::/7) /64 prefix
                bool isGlobal = (b[0] & 0xE0) == 0x20;
                bool isUla    = (b[0] & 0xFE) == 0xFC;
                if (!isGlobal && !isUla) continue;
                std::ostringstream pfx;
                pfx << std::hex << std::setfill('0');
                for (int i = 0; i < 8; ++i) pfx << std::setw(2) << static_cast<unsigned>(b[i]);
                v6Prefixes.insert(pfx.str());
            }
        }
        if (!v6Prefixes.empty()) {
            std::string j;
            for (const auto& p : v6Prefixes) j += p + ";";
            out.ipv6PrefixHash = Sha256HexStr(j).substr(0, 24);
        }
    }

    if (wsaInit) WSACleanup();
}

void MeasureDisplayConfigTiming(AntiSpooferReport& out) {
    UINT32 numPaths = 0, numModes = 0;
    if (GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &numPaths, &numModes) != ERROR_SUCCESS || numPaths == 0) {
        return;
    }
    std::vector<DISPLAYCONFIG_PATH_INFO> paths(numPaths);
    std::vector<DISPLAYCONFIG_MODE_INFO> modes(numModes);
    if (QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &numPaths, paths.data(),
                           &numModes, modes.data(), nullptr) != ERROR_SUCCESS) {
        return;
    }

    std::vector<std::string> pathDescs;
    for (UINT32 i = 0; i < numPaths; ++i) {
        const auto& p = paths[i];
        std::ostringstream ds;
        ds << "TECH=" << static_cast<int>(p.targetInfo.outputTechnology)
           << ":TGT=" << p.targetInfo.id
           << ":HZ=" << p.targetInfo.refreshRate.Numerator << "/" << p.targetInfo.refreshRate.Denominator;
        if (p.targetInfo.modeInfoIdx < numModes &&
            modes[p.targetInfo.modeInfoIdx].infoType == DISPLAYCONFIG_MODE_INFO_TYPE_TARGET) {
            const auto& sig = modes[p.targetInfo.modeInfoIdx].targetMode.targetVideoSignalInfo;
            ds << ":PCLK=" << sig.pixelRate << ":ACT=" << sig.activeSize.cx << "x" << sig.activeSize.cy;
        }
        pathDescs.push_back(ds.str());
    }
    std::sort(pathDescs.begin(), pathDescs.end());
    if (!pathDescs.empty()) {
        std::string j;
        for (const auto& s : pathDescs) j += s + "|";
        out.displayConfigHash = Sha256HexStr(j).substr(0, 24);
    }
}

void CollectDeepBootAndMountForensics(AntiSpooferReport& out, const AttestationStatus& att) {
    auto readRegStr = [](HKEY root, const wchar_t* sub, const wchar_t* val) -> std::string {
        HKEY hk = nullptr;
        if (RegOpenKeyExW(root, sub, 0, KEY_READ, &hk) != ERROR_SUCCESS) return {};
        wchar_t buf[512]{};
        DWORD sz = sizeof(buf), tp = 0;
        std::string s;
        if (RegQueryValueExW(hk, val, nullptr, &tp, reinterpret_cast<LPBYTE>(buf), &sz) == ERROR_SUCCESS &&
            (tp == REG_SZ || tp == REG_EXPAND_SZ)) {
            s = WideToUtf8Local(buf);
            while (!s.empty() && (s.back() == '\0' || std::isspace(static_cast<unsigned char>(s.back())))) s.pop_back();
        }
        RegCloseKey(hk);
        return s;
    };

    // 1. 4-Way SystemInformation vs BIOS vs RSMB SMBIOS cross-check
    out.ctrlSysInfoVendor  = readRegStr(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\SystemInformation", L"SystemManufacturer");
    out.ctrlSysInfoProduct = readRegStr(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\SystemInformation", L"SystemProductName");
    if (att.fw.smbiosReadable && !out.ctrlSysInfoVendor.empty() && !att.fw.sysVendor.empty()) {
        std::string v1 = ToLowerLocal(out.ctrlSysInfoVendor);
        std::string v2 = ToLowerLocal(att.fw.sysVendor);
        if (v1 != v2 && v1.find(v2) == std::string::npos && v2.find(v1) == std::string::npos) {
            out.ctrlSysInfoSplit = true;
        }
    }

    // 2. Kernel Boot Options (TESTSIGNING / NOINTEGRITYCHECKS / DEBUG)
    std::string startOpts = ToLowerLocal(readRegStr(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control", L"SystemStartOptions"));
    if (startOpts.find("testsigning") != std::string::npos) out.bootTestSigningOn = true;
    if (startOpts.find("nointegritychecks") != std::string::npos) out.bootNoIntegrity = true;

    // 3. MountedDevices \DosDevices\C: vs physical GPT PartitionId consistency
    HKEY hMd = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\MountedDevices", 0, KEY_READ, &hMd) == ERROR_SUCCESS) {
        BYTE mdBuf[256]{};
        DWORD mdSz = sizeof(mdBuf), tp = 0;
        if (RegQueryValueExW(hMd, L"\\DosDevices\\C:", nullptr, &tp, mdBuf, &mdSz) == ERROR_SUCCESS && mdSz >= 24) {
            // GPT MountedDevices format is "DMIO:ID:" (8 bytes) + 16-byte Partition GUID
            if (std::memcmp(mdBuf, "DMIO:ID:", 8) == 0 && !out.efiPartGuid.empty()) {
                // Verify physical disks actually expose at least one partition matching this GUID!
                const GUID* cGuid = reinterpret_cast<const GUID*>(mdBuf + 8);
                bool anyGptLayoutRead = false;
                bool anyPhysicalMatch = false;
                for (int idx = 0; idx < 4; ++idx) {
                    std::wstring dpath = L"\\\\.\\PhysicalDrive" + std::to_wstring(idx);
                    HANDLE hd = CreateFileW(dpath.c_str(), FILE_READ_ATTRIBUTES,
                                            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
                    if (hd == INVALID_HANDLE_VALUE) continue;
                    std::vector<uint8_t> lay(4096, 0);
                    DWORD br = 0;
                    if (DeviceIoControl(hd, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, nullptr, 0,
                                        lay.data(), static_cast<DWORD>(lay.size()), &br, nullptr) &&
                        br >= sizeof(DRIVE_LAYOUT_INFORMATION_EX)) {
                        const auto* li = reinterpret_cast<const DRIVE_LAYOUT_INFORMATION_EX*>(lay.data());
                        if (li->PartitionStyle == PARTITION_STYLE_GPT && li->PartitionCount > 0) {
                            anyGptLayoutRead = true;
                            for (DWORD p = 0; p < (std::min<DWORD>)(li->PartitionCount, 16); ++p) {
                                if (std::memcmp(&li->PartitionEntry[p].Gpt.PartitionId, cGuid, sizeof(GUID)) == 0) {
                                    anyPhysicalMatch = true;
                                    break;
                                }
                            }
                        }
                    }
                    CloseHandle(hd);
                    if (anyPhysicalMatch) break;
                }
                // Only flag if at least one physical GPT disk layout was actually read AND none matched MountedDevices C:
                if (anyGptLayoutRead && !anyPhysicalMatch) {
                    out.mountedDevicesMismatch = true;
                }
            }
        }
        RegCloseKey(hMd);
    }
}

void MeasureClockAndTimerJitter(AntiSpooferReport& out) {
    LARGE_INTEGER freq{};
    QueryPerformanceFrequency(&freq);
    out.qpcFreqHz = static_cast<uint64_t>(freq.QuadPart);

    // Calibrate QPC delta vs SystemTimePrecise over a tight ~6ms Sleep window
    LARGE_INTEGER q0{}, q1{};
    FILETIME ft0{}, ft1{};
    GetSystemTimePreciseAsFileTime(&ft0);
    QueryPerformanceCounter(&q0);
    Sleep(6);
    QueryPerformanceCounter(&q1);
    GetSystemTimePreciseAsFileTime(&ft1);

    ULARGE_INTEGER u0{ ft0.dwLowDateTime, ft0.dwHighDateTime };
    ULARGE_INTEGER u1{ ft1.dwLowDateTime, ft1.dwHighDateTime };
    double sysUs = static_cast<double>(u1.QuadPart - u0.QuadPart) * 0.1;
    double qpcUs = (freq.QuadPart > 0)
        ? (static_cast<double>(q1.QuadPart - q0.QuadPart) * 1000000.0 / static_cast<double>(freq.QuadPart))
        : sysUs;
    out.timerJitterRatio = (sysUs > 100.0) ? (qpcUs / sysUs) : 1.0;

    int leaf15[4]{};
    __cpuid(leaf15, 0x15);
    std::ostringstream ss;
    ss << "QPC_HZ=" << out.qpcFreqHz << "|L15=" << leaf15[0] << ":" << leaf15[1] << ":" << leaf15[2];
    out.tscCrystalHash = Sha256HexStr(ss.str()).substr(0, 16);
}

void ScanLiveKernelSpooferTraces(AntiSpooferReport& out) {
    static const char* kKnownSpooferOrByovdTokens[] = {
        "iqvw64e", "ene.sys", "enetechio", "gdrv", "amifldrv", "dbutil_2_3",
        "winring0", "rtcore64", "hwids", "mutante", "volumeid", "macaddresschanger",
        "sechex", "metamorph", "smbioschanger"
    };

    // 1. Live loaded drivers via EnumDeviceDrivers (skipping NULL KASLR-redacted pointers on unprivileged Win11 24H2)
    std::set<std::string> liveDrvNames;
    LPVOID drivers[512]{};
    DWORD cbNeeded = 0;
    if (EnumDeviceDrivers(drivers, sizeof(drivers), &cbNeeded) && cbNeeded > 0) {
        DWORD count = (std::min<DWORD>)(cbNeeded / sizeof(LPVOID), 512);
        for (DWORD i = 0; i < count; ++i) {
            if (!drivers[i]) continue;
            wchar_t nameW[MAX_PATH]{};
            if (GetDeviceDriverBaseNameW(drivers[i], nameW, MAX_PATH) > 0) {
                liveDrvNames.insert(ToLowerLocal(WideToUtf8Local(nameW)));
            }
        }
    }
    if (liveDrvNames.size() < 5) {
        SC_HANDLE hScm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
        if (hScm) {
            DWORD bytesNeed = 0, svcCnt = 0, res = 0;
            EnumServicesStatusExW(hScm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_ACTIVE, nullptr, 0, &bytesNeed, &svcCnt, &res, nullptr);
            if (bytesNeed > 0 && bytesNeed < 4 * 1024 * 1024) {
                std::vector<BYTE> sbuf(bytesNeed);
                if (EnumServicesStatusExW(hScm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_ACTIVE, sbuf.data(), bytesNeed, &bytesNeed, &svcCnt, &res, nullptr)) {
                    auto* svcs = reinterpret_cast<const ENUM_SERVICE_STATUS_PROCESSW*>(sbuf.data());
                    for (DWORD i = 0; i < svcCnt; ++i) {
                        if (svcs[i].lpServiceName) liveDrvNames.insert(ToLowerLocal(WideToUtf8Local(svcs[i].lpServiceName)) + ".sys");
                    }
                }
            }
            CloseServiceHandle(hScm);
        }
    }
    for (const auto& lo : liveDrvNames) {
        for (const char* tok : kKnownSpooferOrByovdTokens) {
            if (lo.find(tok) != std::string::npos) {
                out.kernelSpoofTraceCount++;
                out.spooferArtifacts.push_back("Live Kernel Driver Trace: " + lo + " (matched " + tok + ")");
            }
        }
    }
}

namespace {

struct KryUnicodeString {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
};

struct KryObjectAttributes {
    ULONG Length;
    HANDLE RootDirectory;
    KryUnicodeString* ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
};

struct KryKeyValuePartialInfo {
    ULONG TitleIndex;
    ULONG Type;
    ULONG DataLength;
    UCHAR Data[1];
};

std::string TrimUtf8Nulls(std::string s) {
    while (!s.empty() && (s.back() == '\0' || s.back() == ' ' || s.back() == '\r' || s.back() == '\n')) s.pop_back();
    return s;
}

std::string ReadWinApiRegSzLocal(const wchar_t* sub, const wchar_t* valName) {
    HKEY hk = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS) return {};
    wchar_t buf[512]{};
    DWORD sz = sizeof(buf), tp = 0;
    std::string out;
    if (RegQueryValueExW(hk, valName, nullptr, &tp, reinterpret_cast<LPBYTE>(buf), &sz) == ERROR_SUCCESS &&
        (tp == REG_SZ || tp == REG_EXPAND_SZ)) {
        out = TrimUtf8Nulls(WideToUtf8Local(buf));
    }
    RegCloseKey(hk);
    return out;
}

uint64_t FileTimeToUnixSec(const FILETIME& ft) {
    ULARGE_INTEGER ui{ ft.dwLowDateTime, ft.dwHighDateTime };
    if (ui.QuadPart < 116444736000000000ULL) return 0;
    return (ui.QuadPart - 116444736000000000ULL) / 10000000ULL;
}

uint64_t ReadRegKeyWriteEpoch(const wchar_t* sub) {
    HKEY hk = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS) return 0;
    FILETIME ft{};
    LSTATUS st = RegQueryInfoKeyW(hk, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
                                  nullptr, nullptr, nullptr, nullptr, &ft);
    RegCloseKey(hk);
    return (st == ERROR_SUCCESS) ? FileTimeToUnixSec(ft) : 0;
}

} // namespace

void VerifyWinApiVsNtDirect(AntiSpooferReport& out) {
    HMODULE hNt = GetModuleHandleW(L"ntdll.dll");
    if (!hNt) return;
    using PfnRtlInitUnicodeString = VOID (NTAPI*)(KryUnicodeString*, PCWSTR);
    using PfnNtOpenKey = LONG (NTAPI*)(PHANDLE, ACCESS_MASK, KryObjectAttributes*);
    using PfnNtQueryValueKey = LONG (NTAPI*)(HANDLE, KryUnicodeString*, ULONG, PVOID, ULONG, PULONG);
    using PfnNtClose = LONG (NTAPI*)(HANDLE);

    auto pRtlInit = reinterpret_cast<PfnRtlInitUnicodeString>(GetProcAddress(hNt, "RtlInitUnicodeString"));
    auto pNtOpen = reinterpret_cast<PfnNtOpenKey>(GetProcAddress(hNt, "NtOpenKey"));
    auto pNtQuery = reinterpret_cast<PfnNtQueryValueKey>(GetProcAddress(hNt, "NtQueryValueKey"));
    auto pNtClose = reinterpret_cast<PfnNtClose>(GetProcAddress(hNt, "NtClose"));
    if (!pRtlInit || !pNtOpen || !pNtQuery || !pNtClose) return;

    auto readNtDirect = [&](const wchar_t* ntKeyPath, const wchar_t* valName) -> std::string {
        KryUnicodeString uKey{};
        pRtlInit(&uKey, ntKeyPath);
        KryObjectAttributes oa{};
        oa.Length = sizeof(oa);
        oa.ObjectName = &uKey;
        oa.Attributes = 0x00000040; // OBJ_CASE_INSENSITIVE
        HANDLE hKey = nullptr;
        LONG st = pNtOpen(&hKey, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &oa);
        if (st < 0 || !hKey) return {};
        KryUnicodeString uVal{};
        pRtlInit(&uVal, valName);
        BYTE raw[1024]{};
        ULONG retLen = 0;
        std::string res;
        if (pNtQuery(hKey, &uVal, 2 /*KeyValuePartialInformation*/, raw, sizeof(raw), &retLen) >= 0) {
            auto* kv = reinterpret_cast<const KryKeyValuePartialInfo*>(raw);
            if ((kv->Type == REG_SZ || kv->Type == REG_EXPAND_SZ) && kv->DataLength >= 2 &&
                kv->DataLength <= sizeof(raw) - offsetof(KryKeyValuePartialInfo, Data)) {
                std::wstring w(reinterpret_cast<const wchar_t*>(kv->Data), kv->DataLength / sizeof(wchar_t));
                res = TrimUtf8Nulls(WideToUtf8Local(w));
            }
        }
        pNtClose(hKey);
        return res;
    };

    struct CheckPair { const wchar_t* winSub; const wchar_t* ntPath; const wchar_t* val; const char* tag; };
    const CheckPair pairs[] = {
        { L"SOFTWARE\\Microsoft\\Cryptography", L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\Cryptography", L"MachineGuid", "MachineGuid" },
        { L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"\\Registry\\Machine\\HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemManufacturer", "BiosVendor" }
    };
    for (const auto& cp : pairs) {
        std::string wVal = ToLowerLocal(ReadWinApiRegSzLocal(cp.winSub, cp.val));
        std::string nVal = ToLowerLocal(readNtDirect(cp.ntPath, cp.val));
        if (!wVal.empty() && !nVal.empty() && wVal != nVal) {
            out.ntApiSplitDetected = true;
            out.spooferArtifacts.push_back(std::string("WinAPI vs NtQueryValueKey Split on ") + cp.tag +
                                           " (user-mode hook intercept detected)");
        }
    }
}

void CollectRegistryAndCacheGenealogy(AntiSpooferReport& out) {
    uint64_t installEpoch = 0;
    {
        HKEY hk = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS) {
            DWORD val = 0, sz = sizeof(val), tp = 0;
            if (RegQueryValueExW(hk, L"InstallDate", nullptr, &tp, reinterpret_cast<LPBYTE>(&val), &sz) == ERROR_SUCCESS && tp == REG_DWORD) {
                installEpoch = val;
            }
            RegCloseKey(hk);
        }
    }

    uint64_t cryptoEpoch = ReadRegKeyWriteEpoch(L"SOFTWARE\\Microsoft\\Cryptography");
    uint64_t hwProfEpoch = ReadRegKeyWriteEpoch(L"SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001");
    uint64_t mountEpoch  = ReadRegKeyWriteEpoch(L"SYSTEM\\MountedDevices");

    DWORD enablePrefetch = 3;
    {
        HKEY hk = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                          L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management\\PrefetchParameters",
                          0, KEY_READ | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS) {
            DWORD val = 3, sz = sizeof(val), tp = 0;
            if (RegQueryValueExW(hk, L"EnablePrefetcher", nullptr, &tp, reinterpret_cast<LPBYTE>(&val), &sz) == ERROR_SUCCESS && tp == REG_DWORD) {
                enablePrefetch = val;
            }
            RegCloseKey(hk);
        }
    }

    int pfCount = -1;
    wchar_t winDir[MAX_PATH]{};
    if (GetWindowsDirectoryW(winDir, MAX_PATH) > 0) {
        std::wstring pfGlob = std::wstring(winDir) + L"\\Prefetch\\*.pf";
        WIN32_FIND_DATAW fd{};
        HANDLE hFind = FindFirstFileW(pfGlob.c_str(), &fd);
        if (hFind != INVALID_HANDLE_VALUE) {
            pfCount = 0;
            do { pfCount++; } while (pfCount < 200 && FindNextFileW(hFind, &fd));
            FindClose(hFind);
        } else if (GetLastError() == ERROR_FILE_NOT_FOUND) {
            pfCount = 0;
        }
    }

    uint64_t nowSec = static_cast<uint64_t>(std::time(nullptr));
    // Windows Servicing / Cumulative Update Grace Window (72h): suppresses false flags from legit WinUpdate/DISM!
    uint64_t cbsPkgEpoch = ReadRegKeyWriteEpoch(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages");
    uint64_t wuInstEpoch = ReadRegKeyWriteEpoch(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\Results\\Install");
    bool rebootPending = false;
    {
        HKEY hk = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending", 0, KEY_READ | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS) {
            rebootPending = true;
            RegCloseKey(hk);
        }
    }
    bool recentWinServicing = rebootPending ||
        (cbsPkgEpoch > 0 && nowSec > cbsPkgEpoch && (nowSec - cbsPkgEpoch) < 72ULL * 3600ULL) ||
        (wuInstEpoch > 0 && nowSec > wuInstEpoch && (nowSec - wuInstEpoch) < 72ULL * 3600ULL);

    bool osAged30d = (installEpoch > 0 && nowSec > installEpoch + 30ULL * 86400ULL);
    bool cryptoFresh48h = (cryptoEpoch > 0 && nowSec > cryptoEpoch && (nowSec - cryptoEpoch) < 48ULL * 3600ULL);
    bool hwProfFresh48h = (hwProfEpoch > 0 && nowSec > hwProfEpoch && (nowSec - hwProfEpoch) < 48ULL * 3600ULL);
    bool mountOld14d = (mountEpoch > 0 && cryptoEpoch > mountEpoch + 14ULL * 86400ULL);

    if (recentWinServicing) {
        out.hiveGenealogyAnomaly = false;
        out.hiveGenealogyNote = "COHERENT(winServicing_72h_grace)";
    } else if (osAged30d && cryptoFresh48h && hwProfFresh48h && mountOld14d) {
        out.hiveGenealogyAnomaly = true;
        out.hiveGenealogyNote = "ANOMALY:Crypto+HwProfile_touched_<48h_vs_AgedMountedDevices";
    } else if (osAged30d && enablePrefetch != 0 && pfCount == 0 && cryptoFresh48h) {
        out.hiveGenealogyAnomaly = true;
        out.hiveGenealogyNote = "ANOMALY:ActivePrefetch_Wiped_With_Fresh_CryptoHive";
    } else {
        long long ageDays = (installEpoch > 0 && nowSec > installEpoch) ? static_cast<long long>((nowSec - installEpoch) / 86400ULL) : -1;
        out.hiveGenealogyNote = "COHERENT(osAge=" + std::to_string(ageDays) + "d,pf=" + std::to_string(pfCount) + ")";
    }
}

void CollectPhysicalUsbPortGeometry(AntiSpooferReport& out) {
    HDEVINFO hDev = SetupDiGetClassDevsW(nullptr, L"USB", nullptr, DIGCF_ALLCLASSES | DIGCF_PRESENT);
    if (hDev == INVALID_HANDLE_VALUE) return;

    std::vector<std::string> portNodes;
    SP_DEVINFO_DATA devData{};
    devData.cbSize = sizeof(devData);
    for (DWORD i = 0; SetupDiEnumDeviceInfo(hDev, i, &devData); ++i) {
        wchar_t cls[128]{};
        if (!SetupDiGetDeviceRegistryPropertyW(hDev, &devData, SPDRP_CLASS, nullptr,
                                               reinterpret_cast<PBYTE>(cls), sizeof(cls), nullptr)) {
            continue;
        }
        // Only fixed motherboard Root Hubs / Host Hubs (Class == "USB"), NOT pluggable flash drives or mice
        if (_wcsicmp(cls, L"USB") != 0) continue;

        wchar_t hwId[512]{};
        wchar_t locInfo[256]{};
        DWORD addr = 0;
        SetupDiGetDeviceRegistryPropertyW(hDev, &devData, SPDRP_HARDWAREID, nullptr,
                                          reinterpret_cast<PBYTE>(hwId), sizeof(hwId), nullptr);
        SetupDiGetDeviceRegistryPropertyW(hDev, &devData, SPDRP_LOCATION_INFORMATION, nullptr,
                                          reinterpret_cast<PBYTE>(locInfo), sizeof(locInfo), nullptr);
        SetupDiGetDeviceRegistryPropertyW(hDev, &devData, SPDRP_ADDRESS, nullptr,
                                          reinterpret_cast<PBYTE>(&addr), sizeof(addr), nullptr);

        std::string hw = ToLowerLocal(WideToUtf8Local(hwId));
        std::string lc = ToLowerLocal(WideToUtf8Local(locInfo));
        if (!hw.empty()) {
            portNodes.push_back(hw + "@" + lc + "#" + std::to_string(addr));
        }
    }
    SetupDiDestroyDeviceInfoList(hDev);

    std::sort(portNodes.begin(), portNodes.end());
    portNodes.erase(std::unique(portNodes.begin(), portNodes.end()), portNodes.end());
    out.usbPortNodeCount = static_cast<int>(portNodes.size());
    if (!portNodes.empty()) {
        std::string joined;
        for (const auto& s : portNodes) joined += s + "|";
        out.usbPortGeometryHash = Sha256HexStr(joined).substr(0, 16);
    }
}

void ProbeUnderVpnPhysicalLan(AntiSpooferReport& out) {
    ULONG len = 32768;
    std::vector<BYTE> buf(len);
    auto* p = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data());
    ULONG flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS;
    if (GetAdaptersAddresses(AF_INET, flags, nullptr, p, &len) == ERROR_BUFFER_OVERFLOW) {
        buf.resize(len);
        p = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data());
    }
    if (GetAdaptersAddresses(AF_INET, flags, nullptr, p, &len) != NO_ERROR) return;

    auto isVpnName = [](const std::string& s) {
        static const char* kVpnTokens[] = {
            "wintun", "wireguard", "warp", "cloudflare", "tap-windows", "openvpn",
            "exitlag", "mullvad", "protonvpn", "nordlynx", "tailscale", "zerotier",
            "anyconnect", "tunnel", "fortinet", "pulse secure"
        };
        for (const char* t : kVpnTokens) {
            if (s.find(t) != std::string::npos) return true;
        }
        return false;
    };
    auto isVirtualNic = [](const std::string& s) {
        static const char* kVirt[] = { "hyper-v", "vmware", "virtualbox", "vbox", "loopback", "bluetooth", "teredo" };
        for (const char* t : kVirt) {
            if (s.find(t) != std::string::npos) return true;
        }
        return false;
    };

    std::vector<std::string> physSignals;
    for (auto* a = p; a; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        std::string desc = ToLowerLocal(WideToUtf8Local(a->Description ? a->Description : L""));
        std::string fname = ToLowerLocal(WideToUtf8Local(a->FriendlyName ? a->FriendlyName : L""));

        if (a->IfType == IF_TYPE_TUNNEL || a->IfType == IF_TYPE_PPP || isVpnName(desc) || isVpnName(fname)) {
            out.vpnTunnelActive = true;
            continue;
        }
        if ((a->IfType == IF_TYPE_ETHERNET_CSMACD || a->IfType == IF_TYPE_IEEE80211) && !isVirtualNic(desc)) {
            std::string gwIp;
            if (a->FirstGatewayAddress && a->FirstGatewayAddress->Address.lpSockaddr &&
                a->FirstGatewayAddress->Address.lpSockaddr->sa_family == AF_INET) {
                char ipStr[INET_ADDRSTRLEN]{};
                auto* sin = reinterpret_cast<sockaddr_in*>(a->FirstGatewayAddress->Address.lpSockaddr);
                if (inet_ntop(AF_INET, &sin->sin_addr, ipStr, sizeof(ipStr))) gwIp = ipStr;
            }
            // Privacy-first LAN signal: extract Gateway /24 subnet prefix + Router OUI (first 3 octets) ONLY, never raw home/ISP DNS or client IP
            std::string gwPrefix24;
            if (!gwIp.empty()) {
                auto ld = gwIp.rfind('.');
                gwPrefix24 = (ld != std::string::npos) ? (gwIp.substr(0, ld) + ".0") : gwIp;
            }
            std::string gwOui = (out.gatewayMac.size() >= 8) ? out.gatewayMac.substr(0, 8) : out.gatewayMac;
            if (!gwPrefix24.empty() || !gwOui.empty()) {
                physSignals.push_back(gwPrefix24 + "|" + gwOui);
            }
        }
    }
    std::sort(physSignals.begin(), physSignals.end());
    if (!physSignals.empty()) {
        std::string joined;
        for (const auto& s : physSignals) joined += s + ";";
        out.physicalLanTruthHash = Sha256HexStr(joined).substr(0, 16);
    } else if (!out.gatewayMac.empty()) {
        out.physicalLanTruthHash = Sha256HexStr(out.gatewayMac).substr(0, 16);
    }
}

void AuditRawMouseDevices(AntiSpooferReport& out) {
    UINT num = 0;
    if (GetRawInputDeviceList(nullptr, &num, sizeof(RAWINPUTDEVICELIST)) != 0 || num == 0) return;
    std::vector<RAWINPUTDEVICELIST> list(num);
    if (GetRawInputDeviceList(list.data(), &num, sizeof(RAWINPUTDEVICELIST)) == static_cast<UINT>(-1)) return;
    int mice = 0;
    for (UINT i = 0; i < num; ++i) {
        if (list[i].dwType == RIM_TYPEMOUSE) mice++;
    }
    out.rawMouseDeviceCount = mice;
}

namespace {

std::set<std::string> SnapshotDriverNames() {
    std::set<std::string> out;
    LPVOID drivers[512]{};
    DWORD cb = 0;
    if (EnumDeviceDrivers(drivers, sizeof(drivers), &cb) && cb > 0) {
        DWORD cnt = (std::min<DWORD>)(cb / sizeof(LPVOID), 512);
        for (DWORD i = 0; i < cnt; ++i) {
            if (!drivers[i]) continue;
            wchar_t nw[MAX_PATH]{};
            if (GetDeviceDriverBaseNameW(drivers[i], nw, MAX_PATH) > 0) {
                out.insert(ToLowerLocal(WideToUtf8Local(nw)));
            }
        }
    }
    if (out.size() < 5) {
        SC_HANDLE hScm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
        if (hScm) {
            DWORD bytesNeed = 0, svcCnt = 0, res = 0;
            EnumServicesStatusExW(hScm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_ACTIVE, nullptr, 0, &bytesNeed, &svcCnt, &res, nullptr);
            if (bytesNeed > 0 && bytesNeed < 4 * 1024 * 1024) {
                std::vector<BYTE> sbuf(bytesNeed);
                if (EnumServicesStatusExW(hScm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_ACTIVE, sbuf.data(), bytesNeed, &bytesNeed, &svcCnt, &res, nullptr)) {
                    auto* svcs = reinterpret_cast<const ENUM_SERVICE_STATUS_PROCESSW*>(sbuf.data());
                    for (DWORD i = 0; i < svcCnt; ++i) {
                        if (svcs[i].lpServiceName) out.insert(ToLowerLocal(WideToUtf8Local(svcs[i].lpServiceName)) + ".sys");
                    }
                }
            }
            CloseServiceHandle(hScm);
        }
    }
    return out;
}

std::string SnapshotActiveMacHash() {
    ULONG len = 16384;
    std::vector<BYTE> buf(len);
    auto* p = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data());
    if (GetAdaptersAddresses(AF_INET, 0, nullptr, p, &len) == ERROR_BUFFER_OVERFLOW) {
        buf.resize(len);
        p = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data());
    }
    std::vector<std::string> macs;
    if (GetAdaptersAddresses(AF_INET, 0, nullptr, p, &len) == NO_ERROR) {
        for (auto* a = p; a; a = a->Next) {
            if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK || a->PhysicalAddressLength != 6) continue;
            std::ostringstream m;
            m << std::hex << std::setfill('0');
            for (int i = 0; i < 6; ++i) m << std::setw(2) << static_cast<unsigned>(a->PhysicalAddress[i]);
            macs.push_back(m.str());
        }
    }
    std::sort(macs.begin(), macs.end());
    std::string j;
    for (const auto& s : macs) j += s + ";";
    return j.empty() ? std::string("none") : Sha256HexStr(j).substr(0, 16);
}

std::string SnapshotRegHwSig() {
    auto rd = [](const wchar_t* sub, const wchar_t* val) {
        HKEY hk = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0, KEY_READ, &hk) != ERROR_SUCCESS) return std::string();
        wchar_t b[256]{};
        DWORD sz = sizeof(b), tp = 0;
        std::string r;
        if (RegQueryValueExW(hk, val, nullptr, &tp, reinterpret_cast<LPBYTE>(b), &sz) == ERROR_SUCCESS && tp == REG_SZ) {
            r = WideToUtf8Local(b);
            while (!r.empty() && r.back() == '\0') r.pop_back();
        }
        RegCloseKey(hk);
        return r;
    };
    return rd(L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemManufacturer") + "|" +
           rd(L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemProductName") + "|" +
           rd(L"SOFTWARE\\Microsoft\\Cryptography", L"MachineGuid");
}

int SnapshotUsbKeyCount() {
    HKEY hk = nullptr;
    DWORD subKeys = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Enum\\USB", 0, KEY_READ, &hk) == ERROR_SUCCESS) {
        RegQueryInfoKeyW(hk, nullptr, nullptr, nullptr, &subKeys, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
        RegCloseKey(hk);
    }
    return static_cast<int>(subKeys);
}

} // namespace

RuntimeBaseline CaptureRuntimeBaseline() {
    RuntimeBaseline b;
    b.loadedDrivers = SnapshotDriverNames();
    b.activeMacsHash = SnapshotActiveMacHash();
    b.regBiosSig = SnapshotRegHwSig();
    b.usbEnumCount = SnapshotUsbKeyCount();
    LARGE_INTEGER freq{}, q{};
    FILETIME ft{};
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&q);
    GetSystemTimePreciseAsFileTime(&ft);
    ULARGE_INTEGER ui{ ft.dwLowDateTime, ft.dwHighDateTime };
    b.qpcFreq = static_cast<uint64_t>(freq.QuadPart);
    b.lastQpc = static_cast<uint64_t>(q.QuadPart);
    b.lastSysTime100Ns = ui.QuadPart;
    return b;
}

RuntimeHeartbeatDiff ProbeRuntimeHeartbeatDiff(RuntimeBaseline& b) {
    RuntimeHeartbeatDiff d;
    auto curDrvs = SnapshotDriverNames();
    for (const auto& s : curDrvs) {
        if (b.loadedDrivers.find(s) == b.loadedDrivers.end()) d.driversAdded++;
    }
    std::string curMac = SnapshotActiveMacHash();
    if (!b.activeMacsHash.empty() && curMac != b.activeMacsHash) d.macOrGwChanged = true;

    std::string curReg = SnapshotRegHwSig();
    if (!b.regBiosSig.empty() && curReg != b.regBiosSig) d.regHwChanged = true;

    int curUsb = SnapshotUsbKeyCount();
    d.usbCountDelta = curUsb - b.usbEnumCount;

    LARGE_INTEGER q{};
    FILETIME ft{};
    QueryPerformanceCounter(&q);
    GetSystemTimePreciseAsFileTime(&ft);
    ULARGE_INTEGER ui{ ft.dwLowDateTime, ft.dwHighDateTime };
    if (b.qpcFreq > 0 && ui.QuadPart > b.lastSysTime100Ns + 50000ULL && static_cast<uint64_t>(q.QuadPart) >= b.lastQpc) {
        double sysUs = static_cast<double>(ui.QuadPart - b.lastSysTime100Ns) * 0.1;
        double qpcUs = static_cast<double>(static_cast<uint64_t>(q.QuadPart) - b.lastQpc) * 1000000.0 / static_cast<double>(b.qpcFreq);
        d.beatClockRatio = (sysUs > 100.0) ? (qpcUs / sysUs) : 1.0;
    }
    b.lastQpc = static_cast<uint64_t>(q.QuadPart);
    b.lastSysTime100Ns = ui.QuadPart;
    return d;
}

} // namespace kry
