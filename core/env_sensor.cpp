#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <Windows.h>
#include <winsvc.h>
#include <WinTrust.h>
#include <Softpub.h>
#include <mscat.h>
#include <wincrypt.h>
#include <Psapi.h>
#include <TlHelp32.h>
#include <bcrypt.h>

#include "env_sensor.hpp"
#include "exe_analyzer.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cwctype>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace fs = std::filesystem;

namespace kry {

namespace {

std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int len = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (len <= 0) return {};
    std::string out(len, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), out.data(), len, nullptr, nullptr);
    return out;
}

std::string ToLowerAscii(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::wstring ToLowerWide(std::wstring s) {
    std::transform(s.begin(), s.end(), s.begin(), [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
    return s;
}

bool ContainsInsensitive(const std::string& haystack, const std::string& needle) {
    return ToLowerAscii(haystack).find(ToLowerAscii(needle)) != std::string::npos;
}

std::string ExtractSignerSubjectFromWvtState(HANDLE hWVTStateData) {
    if (!hWVTStateData) return {};
    CRYPT_PROVIDER_DATA* pProvData = WTHelperProvDataFromStateData(hWVTStateData);
    if (!pProvData) return {};
    CRYPT_PROVIDER_SGNR* pSigner = WTHelperGetProvSignerFromChain(pProvData, 0, FALSE, 0);
    if (!pSigner || pSigner->csCertChain == 0 || !pSigner->pasCertChain || !pSigner->pasCertChain[0].pCert) {
        return {};
    }
    wchar_t nameBuf[256]{};
    DWORD n = CertGetNameStringW(pSigner->pasCertChain[0].pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, nameBuf, 256);
    if (n <= 1) return {};
    return WideToUtf8(std::wstring(nameBuf));
}

bool VerifyEmbeddedSignature(const std::wstring& path, std::string& outSigner) {
    WINTRUST_FILE_INFO fileData{};
    fileData.cbStruct = sizeof(WINTRUST_FILE_INFO);
    fileData.pcwszFilePath = path.c_str();

    GUID policyGuid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA wtData{};
    wtData.cbStruct = sizeof(WINTRUST_DATA);
    wtData.dwUIChoice = WTD_UI_NONE;
    wtData.fdwRevocationChecks = WTD_REVOKE_NONE;
    wtData.dwUnionChoice = WTD_CHOICE_FILE;
    wtData.dwStateAction = WTD_STATEACTION_VERIFY;
    wtData.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    wtData.pFile = &fileData;

    LONG status = WinVerifyTrust(nullptr, &policyGuid, &wtData);
    if (status == ERROR_SUCCESS) {
        outSigner = ExtractSignerSubjectFromWvtState(wtData.hWVTStateData);
    }
    wtData.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &policyGuid, &wtData);
    return status == ERROR_SUCCESS;
}

bool TryCatalogSubsystem(const std::wstring& path, const GUID* subsys, const wchar_t* alg, std::string& outSigner) {
    HANDLE hFile = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return false;

    HCATADMIN hCatAdmin = nullptr;
    BOOL ctxOk = alg
        ? CryptCATAdminAcquireContext2(&hCatAdmin, subsys, alg, nullptr, 0)
        : CryptCATAdminAcquireContext(&hCatAdmin, subsys, 0);
    if (!ctxOk || !hCatAdmin) {
        CloseHandle(hFile);
        return false;
    }

    BYTE hashBuf[64]{};
    DWORD hashLen = sizeof(hashBuf);
    BOOL hashed = alg
        ? CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, &hashLen, hashBuf, 0)
        : CryptCATAdminCalcHashFromFileHandle(hFile, &hashLen, hashBuf, 0);
    CloseHandle(hFile);

    if (!hashed || hashLen == 0) {
        CryptCATAdminReleaseContext(hCatAdmin, 0);
        return false;
    }

    std::wstring memberTag;
    {
        std::wstringstream ss;
        ss << std::uppercase << std::hex << std::setfill(L'0');
        for (DWORD i = 0; i < hashLen; ++i) {
            ss << std::setw(2) << static_cast<unsigned int>(hashBuf[i]);
        }
        memberTag = ss.str();
    }

    HCATINFO hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hashBuf, hashLen, 0, nullptr);
    bool verified = false;
    while (hCatInfo) {
        CATALOG_INFO catInfo{};
        catInfo.cbStruct = sizeof(CATALOG_INFO);
        if (CryptCATCatalogInfoFromContext(hCatInfo, &catInfo, 0)) {
            WINTRUST_CATALOG_INFO wci{};
            wci.cbStruct = sizeof(WINTRUST_CATALOG_INFO);
            wci.pcwszCatalogFilePath = catInfo.wszCatalogFile;
            wci.pcwszMemberFilePath = path.c_str();
            wci.pcwszMemberTag = memberTag.c_str();
            wci.pbCalculatedFileHash = hashBuf;
            wci.cbCalculatedFileHash = hashLen;

            GUID policyGuid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            WINTRUST_DATA wtData{};
            wtData.cbStruct = sizeof(WINTRUST_DATA);
            wtData.dwUIChoice = WTD_UI_NONE;
            wtData.fdwRevocationChecks = WTD_REVOKE_NONE;
            wtData.dwUnionChoice = WTD_CHOICE_CATALOG;
            wtData.dwStateAction = WTD_STATEACTION_VERIFY;
            wtData.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
            wtData.pCatalog = &wci;

            LONG status = WinVerifyTrust(nullptr, &policyGuid, &wtData);
            if (status == ERROR_SUCCESS) {
                outSigner = ExtractSignerSubjectFromWvtState(wtData.hWVTStateData);
                verified = true;
            }
            wtData.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(nullptr, &policyGuid, &wtData);
            if (verified) {
                CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
                break;
            }
        }
        hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hashBuf, hashLen, 0, &hCatInfo);
    }

    CryptCATAdminReleaseContext(hCatAdmin, 0);
    return verified;
}

bool VerifyCatalogSignature(const std::wstring& path, std::string& outSigner) {
    GUID driverGuid = DRIVER_ACTION_VERIFY;
    if (TryCatalogSubsystem(path, nullptr, BCRYPT_SHA256_ALGORITHM, outSigner)) return true;
    if (TryCatalogSubsystem(path, nullptr, BCRYPT_SHA1_ALGORITHM, outSigner)) return true;
    if (TryCatalogSubsystem(path, nullptr, nullptr, outSigner)) return true;
    if (TryCatalogSubsystem(path, &driverGuid, BCRYPT_SHA256_ALGORITHM, outSigner)) return true;
    return false;
}

bool IsTrustedOsOrHardwareSigner(const std::string& signer) {
    if (signer.empty()) return false;
    static const char* kTrustedVendors[] = {
        "microsoft", "windows", "advanced micro devices", "amd", "nvidia",
        "intel", "realtek", "gigabyte", "asus", "msi", "asrock",
        "logitech", "razer", "corsair", "steelseries", "samsung", "sandisk",
        "western digital", "crucial", "kingston", "valve", "easyanticheat",
        "battleye", "riot games", "epic games"
    };
    std::string lower = ToLowerAscii(signer);
    for (const char* v : kTrustedVendors) {
        if (lower.find(v) != std::string::npos) return true;
    }
    return false;
}

bool IsMicrosoftOsSigner(const std::string& signer) {
    std::string lower = ToLowerAscii(signer);
    // WHQL 3rd-party drivers carry "Microsoft Windows Hardware Compatibility Publisher";
    // treat only core Microsoft OS signers as inbox OS without going through strict allowlist.
    if (lower.find("hardware compatibility") != std::string::npos) return false;
    return lower.find("microsoft") != std::string::npos || lower.find("windows") != std::string::npos;
}

bool IsCoreDriverFileName(const std::string& driverName) {
    std::string lower = ToLowerAscii(driverName);
    static const char* kVendorAllowedStems[] = {
        "nvlddmkm", "nvhda64v", "nvvad64v", "nvpcf", "amdkmdag", "amdppm", "amdfendr",
        "amdpsp", "amdgpio", "amdpcidev", "amdi2c", "amd_sata", "amdxhci",
        "rt640x64", "rtkvhd64", "rtwlan", "igdkmd", "iastor", "stornvme",
        "e1d68x64", "e2f68", "rzudd", "lgcoretemp", "lghub"
    };
    for (const char* s : kVendorAllowedStems) {
        if (lower.find(ToLowerAscii(s)) != std::string::npos) return true;
    }
    return false;
}

bool IsKnownVulnerableByovdDriver(const std::string& driverName) {
    std::string lower = ToLowerAscii(driverName);
    static const char* kByovd[] = {
        "iqvw64e", "rtcore64", "dbutil_2_3", "ene.sys", "enio", "gdrv", "asrdrv",
        "zam64", "winio", "inpoutx64", "phymem", "hw.sys", "speedfan", "winring0",
        "elbycdio", "capcom", "rzpnk", "mhyprot", "kprocesshacker", "processhacker",
        "procexp", "amifldrv", "atillk64", "atszio", "bsmemx64", "echo_driver"
    };
    for (const char* k : kByovd) {
        if (lower.find(k) != std::string::npos) return true;
    }
    return false;
}

bool IsSuspectImportName(const std::string& name) {
    static const char* kFlaggedApis[] = {
        "NtReadVirtualMemory", "NtWriteVirtualMemory", "ZwMapViewOfSection",
        "MmCopyVirtualMemory", "ReadProcessMemory", "WriteProcessMemory",
        "OpenProcess", "VirtualAllocEx", "CreateRemoteThread",
        "SetWindowsHookEx", "D3D11CreateDeviceAndSwapChain", "Direct3DCreate9",
        "BitBlt", "GetAsyncKeyState", "SendInput", "mouse_event",
        "DeviceIoControl", "NtCreateSection", "NtMapViewOfSection"
    };
    for (const char* api : kFlaggedApis) {
        if (name == api) return true;
    }
    return false;
}

std::string NormalizeKernelPath(const std::wstring& raw) {
    // Expand %SystemRoot% / environment variables if present in SCM ImagePath
    wchar_t expanded[MAX_PATH * 2]{};
    DWORD nExp = ExpandEnvironmentStringsW(raw.c_str(), expanded, MAX_PATH * 2);
    std::string s = (nExp > 0 && nExp < MAX_PATH * 2) ? WideToUtf8(expanded) : WideToUtf8(raw);
    // Trim leading/trailing quotes or whitespace
    while (!s.empty() && (s.front() == '"' || s.front() == ' ')) s.erase(s.begin());
    while (!s.empty() && (s.back() == '"' || s.back() == ' ')) s.pop_back();
    std::string lower = ToLowerAscii(s);
    wchar_t winDir[MAX_PATH]{};
    GetWindowsDirectoryW(winDir, MAX_PATH);
    std::string winStr = WideToUtf8(winDir);

    const std::string sysRootPrefix = "\\systemroot\\";
    if (lower.rfind(sysRootPrefix, 0) == 0) {
        return winStr + "\\" + s.substr(sysRootPrefix.size());
    }
    const std::string dosPrefix = "\\??\\";
    if (s.rfind(dosPrefix, 0) == 0) {
        return s.substr(dosPrefix.size());
    }
    // SCM inbox driver ImagePath is often relative: "system32\DRIVERS\ACPI.sys"
    if (lower.rfind("system32\\", 0) == 0 || lower.rfind("syswow64\\", 0) == 0) {
        return winStr + "\\" + s;
    }
    return s;
}

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    int len = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    if (len <= 0) return {};
    std::wstring w(len, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), w.data(), len);
    return w;
}

struct EnumOverlayCtx {
    std::vector<OverlayFinding>* out = nullptr;
};

BOOL CALLBACK EnumOverlayProc(HWND hwnd, LPARAM lParam) {
    auto* ctx = reinterpret_cast<EnumOverlayCtx*>(lParam);
    if (!IsWindowVisible(hwnd)) return TRUE;

    LONG_PTR exStyle = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
    bool topmost = (exStyle & WS_EX_TOPMOST) != 0;
    bool transparent = (exStyle & WS_EX_TRANSPARENT) != 0;
    bool layered = (exStyle & WS_EX_LAYERED) != 0;

    if (!topmost && !(transparent && layered)) return TRUE;

    RECT rc{};
    GetWindowRect(hwnd, &rc);
    int w = rc.right - rc.left;
    int h = rc.bottom - rc.top;
    if (w < 200 || h < 200) return TRUE;

    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);

    wchar_t titleBuf[256]{};
    GetWindowTextW(hwnd, titleBuf, 256);
    wchar_t classBuf[128]{};
    GetClassNameW(hwnd, classBuf, 128);

    std::string procName = "<unknown>";
    bool signedOk = false;
    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (hProc) {
        wchar_t imgBuf[MAX_PATH]{};
        DWORD sz = MAX_PATH;
        if (QueryFullProcessImageNameW(hProc, 0, imgBuf, &sz)) {
            std::wstring fullW(imgBuf, sz);
            procName = fs::path(fullW).filename().string();
            if (topmost && (transparent || layered)) {
                std::string signer;
                bool cat = false;
                signedOk = VerifyBinarySignature(fullW, signer, cat);
            }
        }
        CloseHandle(hProc);
    }

    OverlayFinding f;
    f.pid = pid;
    f.hwnd = reinterpret_cast<uint64_t>(hwnd);
    f.processName = procName;
    f.windowClass = WideToUtf8(classBuf);
    f.windowTitle = WideToUtf8(titleBuf);
    f.exStyle = static_cast<uint32_t>(exStyle);
    f.signedBinary = signedOk;
    f.suspicious = topmost && transparent && layered;
    if (f.suspicious) {
        f.reason = signedOk ? "Topmost+Transparent+Layered overlay"
                            : "Unsigned Topmost+Transparent+Layered overlay";
    } else if (topmost) {
        f.reason = "Topmost window";
    } else {
        f.reason = "Transparent+Layered window";
    }
    ctx->out->push_back(std::move(f));
    return TRUE;
}

bool HasSuspiciousNameDisguise(const std::string& fileName, const std::vector<std::string>& imports) {
    if (imports.empty()) return false;
    std::string lower = ToLowerAscii(fileName);
    bool neutralName = (lower.find("svc") != std::string::npos ||
                        lower.find("host") != std::string::npos ||
                        lower.find("helper") != std::string::npos ||
                        lower.find("update") != std::string::npos ||
                        lower.find("audio") != std::string::npos ||
                        lower.find("system") != std::string::npos ||
                        lower.find("overlay") != std::string::npos);

    bool hasMemoryOrOverlayApi = false;
    for (const auto& imp : imports) {
        if (imp == "NtReadVirtualMemory" || imp == "NtWriteVirtualMemory" ||
            imp == "ReadProcessMemory" || imp == "WriteProcessMemory" ||
            imp == "D3D11CreateDeviceAndSwapChain" || imp == "OpenProcess" ||
            imp == "DeviceIoControl" || imp == "CreateRemoteThread") {
            hasMemoryOrOverlayApi = true;
            break;
        }
    }
    return hasMemoryOrOverlayApi && (neutralName || imports.size() >= 3);
}

} // namespace

bool VerifyBinarySignature(const std::wstring& path, std::string& outSignerSubject, bool& outCatalogSigned) {
    outSignerSubject.clear();
    outCatalogSigned = false;
    if (VerifyEmbeddedSignature(path, outSignerSubject)) {
        return true;
    }
    if (VerifyCatalogSignature(path, outSignerSubject)) {
        outCatalogSigned = true;
        return true;
    }
    return false;
}

std::string ComputeFileSha256(const std::wstring& path) {
    std::ifstream f(fs::path(path), std::ios::binary);
    if (!f) return "<unreadable>";

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0))) {
        return "<bcrypt-err>";
    }

    DWORD hashObjSize = 0, dataLen = 0;
    BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&hashObjSize), sizeof(DWORD), &dataLen, 0);
    std::vector<BYTE> hashObj(hashObjSize);

    if (!BCRYPT_SUCCESS(BCryptCreateHash(hAlg, &hHash, hashObj.data(), hashObjSize, nullptr, 0, 0))) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return "<hash-err>";
    }

    std::vector<char> buf(64 * 1024);
    while (f.read(buf.data(), static_cast<std::streamsize>(buf.size())) || f.gcount() > 0) {
        BCryptHashData(hHash, reinterpret_cast<PUCHAR>(buf.data()), static_cast<ULONG>(f.gcount()), 0);
    }

    BYTE digest[32]{};
    BCryptFinishHash(hHash, digest, 32, 0);
    BCryptDestroyHash(hHash);
    BCryptCloseAlgorithmProvider(hAlg, 0);

    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (BYTE b : digest) oss << std::setw(2) << static_cast<int>(b);
    return oss.str();
}

std::vector<std::string> ExtractPeImports(const std::wstring& path) {
    std::vector<std::string> flagged;
    HANDLE hFile = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return flagged;

    LARGE_INTEGER fileSize{};
    if (!GetFileSizeEx(hFile, &fileSize) || fileSize.QuadPart < sizeof(IMAGE_DOS_HEADER) || fileSize.QuadPart > 64LL * 1024 * 1024) {
        CloseHandle(hFile);
        return flagged;
    }

    HANDLE hMap = CreateFileMappingW(hFile, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (!hMap) {
        CloseHandle(hFile);
        return flagged;
    }

    const auto* base = static_cast<const BYTE*>(MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 0));
    if (!base) {
        CloseHandle(hMap);
        CloseHandle(hFile);
        return flagged;
    }

    const size_t maxSize = static_cast<size_t>(fileSize.QuadPart);
    auto rvaToOffset = [&](DWORD rva, const IMAGE_SECTION_HEADER* secs, WORD numSecs) -> DWORD {
        for (WORD i = 0; i < numSecs; ++i) {
            DWORD va = secs[i].VirtualAddress;
            DWORD span = (std::max)(secs[i].Misc.VirtualSize, secs[i].SizeOfRawData);
            if (rva >= va && rva < va + span) {
                DWORD off = rva - va + secs[i].PointerToRawData;
                return (off < maxSize) ? off : 0;
            }
        }
        return 0;
    };

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew > 0 && static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) <= maxSize) {
        const auto* nt64 = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
        if (nt64->Signature == IMAGE_NT_SIGNATURE) {
            bool is64 = (nt64->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC);
            DWORD importRva = 0;
            if (is64) {
                importRva = nt64->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
            } else {
                const auto* nt32 = reinterpret_cast<const IMAGE_NT_HEADERS32*>(base + dos->e_lfanew);
                importRva = nt32->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
            }

            WORD numSecs = nt64->FileHeader.NumberOfSections;
            const auto* secs = IMAGE_FIRST_SECTION(nt64);
            if (importRva != 0 && reinterpret_cast<const BYTE*>(secs + numSecs) <= base + maxSize) {
                DWORD impOff = rvaToOffset(importRva, secs, numSecs);
                if (impOff != 0) {
                    const auto* desc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(base + impOff);
                    std::unordered_set<std::string> seen;
                    for (; reinterpret_cast<const BYTE*>(desc + 1) <= base + maxSize && desc->Name != 0; ++desc) {
                        DWORD thunkRva = desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk;
                        DWORD thunkOff = rvaToOffset(thunkRva, secs, numSecs);
                        if (thunkOff == 0) continue;

                        if (is64) {
                            const auto* thunk = reinterpret_cast<const IMAGE_THUNK_DATA64*>(base + thunkOff);
                            for (; reinterpret_cast<const BYTE*>(thunk + 1) <= base + maxSize && thunk->u1.AddressOfData != 0; ++thunk) {
                                if (!IMAGE_SNAP_BY_ORDINAL64(thunk->u1.Ordinal)) {
                                    DWORD nameOff = rvaToOffset(static_cast<DWORD>(thunk->u1.AddressOfData), secs, numSecs);
                                    if (nameOff != 0 && nameOff + 4 < maxSize) {
                                        const auto* ibn = reinterpret_cast<const IMAGE_IMPORT_BY_NAME*>(base + nameOff);
                                        std::string fn(reinterpret_cast<const char*>(ibn->Name));
                                        if (IsSuspectImportName(fn) && seen.insert(fn).second) flagged.push_back(fn);
                                    }
                                }
                            }
                        } else {
                            const auto* thunk = reinterpret_cast<const IMAGE_THUNK_DATA32*>(base + thunkOff);
                            for (; reinterpret_cast<const BYTE*>(thunk + 1) <= base + maxSize && thunk->u1.AddressOfData != 0; ++thunk) {
                                if (!IMAGE_SNAP_BY_ORDINAL32(thunk->u1.Ordinal)) {
                                    DWORD nameOff = rvaToOffset(thunk->u1.AddressOfData, secs, numSecs);
                                    if (nameOff != 0 && nameOff + 4 < maxSize) {
                                        const auto* ibn = reinterpret_cast<const IMAGE_IMPORT_BY_NAME*>(base + nameOff);
                                        std::string fn(reinterpret_cast<const char*>(ibn->Name));
                                        if (IsSuspectImportName(fn) && seen.insert(fn).second) flagged.push_back(fn);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    UnmapViewOfFile(base);
    CloseHandle(hMap);
    CloseHandle(hFile);
    return flagged;
}

std::vector<DriverAuditEntry> AuditLoadedKernelDrivers() {
    std::vector<DriverAuditEntry> out;
    std::unordered_set<std::string> seenNormPaths;

    auto auditOneDriver = [&](const std::string& rawName, const std::wstring& rawImagePath) {
        std::string normPath = NormalizeKernelPath(rawImagePath);
        std::string key = normPath.empty() ? rawName : normPath;
        std::transform(key.begin(), key.end(), key.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        if (key.empty() || seenNormPaths.count(key)) return;
        seenNormPaths.insert(key);

        DriverAuditEntry entry;
        entry.name = rawName;
        entry.path = normPath;
        if (entry.name.empty() && !entry.path.empty()) {
            auto slash = entry.path.find_last_of("\\/");
            entry.name = (slash == std::string::npos) ? entry.path : entry.path.substr(slash + 1);
        }

        std::wstring wideNorm = Utf8ToWide(entry.path);
        std::string signer;
        bool catSigned = false;
        bool sigOk = !wideNorm.empty() && fs::exists(fs::path(wideNorm)) && VerifyBinarySignature(wideNorm, signer, catSigned);

        entry.signerSubject = signer.empty() ? (sigOk ? "<Verified (No CN)>" : "<Unsigned / Unreadable>") : signer;
        if (catSigned && sigOk) {
            entry.signerSubject += " [CAT]";
        }

        entry.signedMicrosoftOrVendor = sigOk;
        entry.flaggedLegacyByovd = IsKnownVulnerableByovdDriver(entry.name);
        if (!wideNorm.empty() && fs::exists(fs::path(wideNorm))) {
            EnrichDriverPeAndVulnerability(entry, wideNorm);
        }
        entry.inStrictAllowlist = entry.signedMicrosoftOrVendor &&
                                  !entry.flaggedLegacyByovd &&
                                  !entry.ancientOrCveVulnerable &&
                                  (IsMicrosoftOsSigner(signer) || IsCoreDriverFileName(entry.name));

        if (!entry.inStrictAllowlist || entry.flaggedLegacyByovd || entry.ancientOrCveVulnerable) {
            entry.sha256 = wideNorm.empty() ? "<n/a>" : ComputeFileSha256(wideNorm);
        }
        out.push_back(std::move(entry));
    };

    // 1) Try EnumDeviceDrivers (works when elevated or pre-Win11-24H2; on unprivileged Win11 24H2 KASLR zeroes all pointers!)
    std::vector<LPVOID> drivers(1024, nullptr);
    DWORD needed = 0;
    size_t nonNullCount = 0;
    if (EnumDeviceDrivers(drivers.data(), static_cast<DWORD>(drivers.size() * sizeof(LPVOID)), &needed)) {
        size_t count = (std::min)(drivers.size(), static_cast<size_t>(needed / sizeof(LPVOID)));
        for (size_t i = 0; i < count; ++i) {
            if (drivers[i] == nullptr) continue; // Skip KASLR-redacted NULL pointers (avoids 221x ntoskrnl.exe bug!)
            nonNullCount++;
            wchar_t baseName[MAX_PATH]{};
            wchar_t fullPath[MAX_PATH]{};
            GetDeviceDriverBaseNameW(drivers[i], baseName, MAX_PATH);
            GetDeviceDriverFileNameW(drivers[i], fullPath, MAX_PATH);
            auditOneDriver(WideToUtf8(baseName), fullPath);
        }
    }

    // 2) Unprivileged Win11 24H2 Ring-3 fallback: enumerate ACTIVE running kernel driver services via SCM + ImagePath!
    if (nonNullCount < 5) {
        SC_HANDLE hScm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
        if (hScm) {
            DWORD bytesNeeded = 0, svcCount = 0, resume = 0;
            EnumServicesStatusExW(hScm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_ACTIVE,
                                  nullptr, 0, &bytesNeeded, &svcCount, &resume, nullptr);
            if (bytesNeeded > 0 && bytesNeeded < 4 * 1024 * 1024) {
                std::vector<BYTE> buf(bytesNeeded);
                if (EnumServicesStatusExW(hScm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_ACTIVE,
                                          buf.data(), bytesNeeded, &bytesNeeded, &svcCount, &resume, nullptr)) {
                    auto* svcs = reinterpret_cast<const ENUM_SERVICE_STATUS_PROCESSW*>(buf.data());
                    for (DWORD i = 0; i < svcCount; ++i) {
                        std::wstring svcName = svcs[i].lpServiceName ? svcs[i].lpServiceName : L"";
                        if (svcName.empty()) continue;
                        std::wstring regPath = L"SYSTEM\\CurrentControlSet\\Services\\" + svcName;
                        HKEY hKey = nullptr;
                        std::wstring imgPath;
                        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, regPath.c_str(), 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
                            wchar_t pbuf[512]{};
                            DWORD psz = sizeof(pbuf), ptype = 0;
                            if (RegQueryValueExW(hKey, L"ImagePath", nullptr, &ptype, reinterpret_cast<PBYTE>(pbuf), &psz) == ERROR_SUCCESS &&
                                (ptype == REG_EXPAND_SZ || ptype == REG_SZ)) {
                                imgPath = pbuf;
                            }
                            RegCloseKey(hKey);
                        }
                        if (imgPath.empty()) {
                            imgPath = L"\\SystemRoot\\System32\\drivers\\" + svcName + L".sys";
                        }
                        std::string fileName = WideToUtf8(svcName) + ".sys";
                        auto slash = imgPath.find_last_of(L"\\/");
                        if (slash != std::wstring::npos && slash + 1 < imgPath.size()) {
                            fileName = WideToUtf8(imgPath.substr(slash + 1));
                        }
                        auditOneDriver(fileName, imgPath);
                    }
                }
            }
            CloseServiceHandle(hScm);
        }
    }
    return out;
}

std::vector<EnvBinaryFinding> AuditRunningProcesses() {
    std::vector<EnvBinaryFinding> out;
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap == INVALID_HANDLE_VALUE) return out;

    struct CachedBinaryCheck {
        bool sigChecked = false;
        bool signedOk = false;
        std::string signer;
        std::vector<std::string> imports;
    };
    std::unordered_map<std::wstring, CachedBinaryCheck> cache;
    std::unordered_set<std::wstring> reportedPaths;
    const DWORD selfPid = GetCurrentProcessId();

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(hSnap, &pe)) {
        do {
            if (pe.th32ProcessID <= 4 || pe.th32ProcessID == selfPid) continue;
            HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
            if (!hProc) continue;

            wchar_t pathBuf[MAX_PATH]{};
            DWORD len = MAX_PATH;
            BOOL gotPath = QueryFullProcessImageNameW(hProc, 0, pathBuf, &len);
            CloseHandle(hProc);
            if (!gotPath || len == 0) continue;

            std::wstring fullW(pathBuf, len);
            std::wstring lowerW = ToLowerWide(fullW);

            auto& info = cache[lowerW];
            if (!info.sigChecked) {
                info.sigChecked = true;
                bool cat = false;
                info.signedOk = VerifyBinarySignature(fullW, info.signer, cat);
                bool inWindowsDir = (lowerW.find(L"\\windows\\") != std::wstring::npos);
                if (!info.signedOk || !inWindowsDir) {
                    info.imports = ExtractPeImports(fullW);
                }
            }

            std::string fileName = fs::path(fullW).filename().string();
            bool inWindowsDir = (lowerW.find(L"\\windows\\") != std::wstring::npos);
            bool inTempOrDesktop = (lowerW.find(L"\\desktop\\") != std::wstring::npos ||
                                    lowerW.find(L"\\downloads\\") != std::wstring::npos ||
                                    lowerW.find(L"\\temp\\") != std::wstring::npos);

            bool flagUnsignedNonWin = (!info.signedOk && !inWindowsDir && !info.imports.empty());
            bool flagTempImports = (inTempOrDesktop && !info.imports.empty());
            bool flagDisguised = (!info.signedOk && HasSuspiciousNameDisguise(fileName, info.imports));

            if ((flagUnsignedNonWin || flagTempImports || flagDisguised || !inWindowsDir) && reportedPaths.insert(lowerW).second) {
                auto deep = AnalyzeExecutableDeep(fullW, pe.th32ProcessID, true, info.signedOk, info.imports);
                if (flagDisguised) deep.nameBehaviorMismatch = true;
                if (flagUnsignedNonWin || flagTempImports || deep.gibberishName || deep.packedOrCrypted || deep.anomalyScore >= 45) {
                    out.push_back(std::move(deep));
                }
            }
        } while (Process32NextW(hSnap, &pe));
    }

    CloseHandle(hSnap);
    return out;
}

std::vector<OverlayFinding> AuditTopmostOverlays() {
    std::vector<OverlayFinding> out;
    EnumOverlayCtx ctx{&out};
    EnumWindows(EnumOverlayProc, reinterpret_cast<LPARAM>(&ctx));
    return out;
}

std::vector<EnvBinaryFinding> AuditDesktopAndTempBinaries() {
    std::vector<EnvBinaryFinding> findings;
    std::vector<fs::path> dirs;

    auto addEnvDir = [&](const wchar_t* var, const wchar_t* sub) {
        wchar_t buf[MAX_PATH]{};
        if (GetEnvironmentVariableW(var, buf, MAX_PATH) > 0) {
            fs::path p = fs::path(buf);
            if (sub && *sub) p /= sub;
            if (fs::exists(p) && fs::is_directory(p)) dirs.push_back(p);
        }
    };

    addEnvDir(L"USERPROFILE", L"Desktop");
    addEnvDir(L"USERPROFILE", L"Downloads");
    addEnvDir(L"TEMP", L"");

    int scanned = 0;
    std::error_code ec;
    for (const auto& root : dirs) {
        for (fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied, ec), end;
             it != end && scanned < 200;
             it.increment(ec)) {
            if (it.depth() > 2) {
                it.disable_recursion_pending();
                continue;
            }
            if (!it->is_regular_file(ec)) continue;
            auto ext = ToLowerAscii(it->path().extension().string());
            if (ext != ".exe" && ext != ".dll" && ext != ".sys") continue;
            scanned++;

            std::string signer;
            bool cat = false;
            bool signedOk = VerifyBinarySignature(it->path().wstring(), signer, cat);
            auto imports = ExtractPeImports(it->path().wstring());
            auto f = AnalyzeExecutableDeep(it->path().wstring(), 0, false, signedOk, imports);
            if (!signedOk && HasSuspiciousNameDisguise(f.fileName, f.suspiciousImports)) {
                f.nameBehaviorMismatch = true;
                f.anomalyScore = (std::max)(f.anomalyScore, 65);
            }
            if (!f.signedBinary &&
                (f.nameBehaviorMismatch || f.gibberishName || (f.packedOrCrypted && !f.suspiciousImports.empty()) ||
                 f.suspiciousImports.size() >= 2 || f.anomalyScore >= 55)) {
                findings.push_back(std::move(f));
            }
        }
    }
    return findings;
}

EnvBinaryFinding InspectSingleExeFile(const std::wstring& path) {
    std::string signer;
    bool cat = false;
    bool signedOk = VerifyBinarySignature(path, signer, cat);
    auto imports = ExtractPeImports(path);
    auto f = AnalyzeExecutableDeep(path, 0, false, signedOk, imports);
    if (!signedOk && HasSuspiciousNameDisguise(f.fileName, f.suspiciousImports)) {
        f.nameBehaviorMismatch = true;
        f.anomalyScore = (std::max)(f.anomalyScore, 65);
    }
    return f;
}

int CountPrefetchEntries(std::vector<std::string>& sampleNames) {
    sampleNames.clear();
    wchar_t winDir[MAX_PATH]{};
    if (GetWindowsDirectoryW(winDir, MAX_PATH) == 0) return -1;

    fs::path pfDir = fs::path(winDir) / "Prefetch";
    std::error_code ec;
    if (!fs::exists(pfDir, ec) || !fs::is_directory(pfDir, ec)) return -1;

    int count = 0;
    for (fs::directory_iterator it(pfDir, fs::directory_options::skip_permission_denied, ec), end;
         it != end;
         it.increment(ec)) {
        if (ec) return -1;
        if (it->is_regular_file(ec) && ToLowerAscii(it->path().extension().string()) == ".pf") {
            count++;
            if (sampleNames.size() < 5) {
                sampleNames.push_back(it->path().filename().string());
            }
        }
    }
    return count;
}


} // namespace kry
