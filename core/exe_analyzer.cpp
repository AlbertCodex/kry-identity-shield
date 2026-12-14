#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "exe_analyzer.hpp"
#include <Windows.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <sstream>

namespace fs = std::filesystem;

namespace kry {

namespace {

std::string ToLowerAscii(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

double ComputeShannonEntropy(const uint8_t* data, size_t len) {
    if (!data || len == 0) return 0.0;
    std::array<size_t, 256> freq{};
    for (size_t i = 0; i < len; ++i) freq[data[i]]++;
    double ent = 0.0;
    double dlen = static_cast<double>(len);
    for (size_t c : freq) {
        if (c == 0) continue;
        double p = static_cast<double>(c) / dlen;
        ent -= p * std::log2(p);
    }
    return ent;
}

void AnalyzeFilenameGibberish(const std::string& fileName, const std::string& lowerFullPath, EnvBinaryFinding& out) {
    std::string stem = fileName;
    auto dot = stem.rfind('.');
    if (dot != std::string::npos) stem = stem.substr(0, dot);
    std::string s = ToLowerAscii(stem);

    out.filenameEntropy = ComputeShannonEntropy(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    if (s.size() < 7) return;
    // Ignore normal multi-word installer names and standard app helpers/versioned names
    if (s.find(' ') != std::string::npos || s.find("setup") != std::string::npos ||
        s.find("installer") != std::string::npos || s.find("helper") != std::string::npos ||
        s.find('.') != std::string::npos) {
        return;
    }

    int vowels = 0;
    int letters = 0;
    int digits = 0;
    int transitions = 0;
    int maxConsonantStreak = 0;
    int curConsonantStreak = 0;
    int prevKind = -1; // 0=alpha, 1=digit

    auto isVowel = [](char ch) {
        return ch == 'a' || ch == 'e' || ch == 'i' || ch == 'o' || ch == 'u' || ch == 'y';
    };

    for (char c : s) {
        int kind = -1;
        if (c >= 'a' && c <= 'z') {
            letters++;
            kind = 0;
            if (isVowel(c)) {
                vowels++;
                curConsonantStreak = 0;
            } else {
                curConsonantStreak++;
                if (curConsonantStreak > maxConsonantStreak) maxConsonantStreak = curConsonantStreak;
            }
        } else if (c >= '0' && c <= '9') {
            digits++;
            kind = 1;
            curConsonantStreak = 0;
        } else {
            curConsonantStreak = 0;
        }
        if (kind != -1 && prevKind != -1 && kind != prevKind) {
            transitions++;
        }
        if (kind != -1) prevKind = kind;
    }

    double vowelRatio = (letters > 0) ? (static_cast<double>(vowels) / static_cast<double>(letters)) : 0.0;
    bool inSketchyDir = (lowerFullPath.find("\\temp\\") != std::string::npos ||
                         lowerFullPath.find("\\downloads\\") != std::string::npos ||
                         lowerFullPath.find("\\desktop\\") != std::string::npos ||
                         lowerFullPath.find("\\appdata\\local\\") != std::string::npos ||
                         lowerFullPath.find("\\users\\public\\") != std::string::npos);

    int signals = 0;
    if (maxConsonantStreak >= 4) signals++;
    if (transitions >= 2 && digits >= 2) signals++;
    if (letters >= 6 && vowelRatio < 0.22) signals++;
    if (out.filenameEntropy >= 3.15 && s.size() >= 9) signals++;
    if (inSketchyDir) signals++;

    if (signals >= 3 || (maxConsonantStreak >= 4 && transitions >= 2)) {
        out.gibberishName = true;
        out.exeFlags.push_back("GIBBERISH_RANDOM_NAME(" + fileName + ",ent=" +
                               std::to_string(static_cast<int>(out.filenameEntropy * 10) / 10.0).substr(0, 4) + ")");
    }
}

bool HasVersionResource(const std::wstring& fullPath, std::string& outFileVer) {
    DWORD dummy = 0;
    DWORD sz = GetFileVersionInfoSizeW(fullPath.c_str(), &dummy);
    if (sz == 0 || sz > 1024 * 1024) return false;
    std::vector<uint8_t> buf(sz);
    if (!GetFileVersionInfoW(fullPath.c_str(), 0, sz, buf.data())) return false;
    VS_FIXEDFILEINFO* ffi = nullptr;
    UINT len = 0;
    if (VerQueryValueW(buf.data(), L"\\", reinterpret_cast<LPVOID*>(&ffi), &len) && ffi && len >= sizeof(VS_FIXEDFILEINFO)) {
        std::ostringstream oss;
        oss << HIWORD(ffi->dwFileVersionMS) << "." << LOWORD(ffi->dwFileVersionMS) << "."
            << HIWORD(ffi->dwFileVersionLS) << "." << LOWORD(ffi->dwFileVersionLS);
        outFileVer = oss.str();
        return true;
    }
    return false;
}

bool IsKnownPackerSection(const char name[8]) {
    std::string sec;
    for (int i = 0; i < 8 && name[i] != '\0'; ++i) sec.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(name[i]))));
    return (sec.find("vmp") != std::string::npos ||
            sec.find("themida") != std::string::npos ||
            sec.find("enigma") != std::string::npos ||
            sec.find("upx") != std::string::npos ||
            sec.find("aspack") != std::string::npos ||
            sec.find("nsp") != std::string::npos ||
            sec.find("obsid") != std::string::npos);
}

} // namespace

EnvBinaryFinding AnalyzeExecutableDeep(const std::wstring& fullPath,
                                       uint32_t pid,
                                       bool isRunning,
                                       bool signedOk,
                                       const std::vector<std::string>& imports) {
    EnvBinaryFinding out;
    out.fullPath = fs::path(fullPath).string();
    out.fileName = fs::path(fullPath).filename().string();
    out.pid = pid;
    out.isRunningProcess = isRunning;
    out.signedBinary = signedOk;
    out.suspiciousImports = imports;

    if (GetFileAttributesW(fullPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
        return out;
    }

    std::string lowerFull = ToLowerAscii(out.fullPath);
    bool inWindows = (lowerFull.find("\\windows\\") != std::string::npos);

    if (!signedOk && !inWindows) {
        AnalyzeFilenameGibberish(out.fileName, lowerFull, out);
    }

    std::string fileVer;
    if (!HasVersionResource(fullPath, fileVer) && !inWindows && !signedOk) {
        out.missingVersionMeta = true;
        out.exeFlags.push_back("MISSING_VERSION_INFO");
    }

    HANDLE hFile = CreateFileW(fullPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER fsz{};
        if (GetFileSizeEx(hFile, &fsz) && fsz.QuadPart >= sizeof(IMAGE_DOS_HEADER) && fsz.QuadPart <= 64LL * 1024 * 1024) {
            HANDLE hMap = CreateFileMappingW(hFile, nullptr, PAGE_READONLY, 0, 0, nullptr);
            if (hMap) {
                const auto* base = static_cast<const uint8_t*>(MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 0));
                if (base) {
                    size_t maxSz = static_cast<size_t>(fsz.QuadPart);
                    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
                    if (dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew > 0 &&
                        static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS32) <= maxSz) {
                        const auto* fh = reinterpret_cast<const IMAGE_FILE_HEADER*>(base + dos->e_lfanew + 4);
                        const uint32_t stamp = fh->TimeDateStamp;
                        const uint64_t nowEpoch = static_cast<uint64_t>(std::time(nullptr));

                        if (!signedOk && !inWindows && stamp != 0 && stamp <= nowEpoch + 86400ULL && (nowEpoch - stamp) <= 30ULL * 86400ULL) {
                            out.freshBuildStamp = true;
                            out.exeFlags.push_back("RECOMPILED_FRESH_BUILD(<30d)");
                        } else if (!signedOk && !inWindows && (stamp == 0 || stamp == 0xFFFFFFFFu || stamp > nowEpoch + 86400ULL * 30ULL)) {
                            out.exeFlags.push_back("SYNTHETIC_OR_WIPED_TIMESTAMP");
                        }

                        WORD optSize = fh->SizeOfOptionalHeader;
                        size_t secOff = static_cast<size_t>(dos->e_lfanew) + 4 + sizeof(IMAGE_FILE_HEADER) + optSize;
                        WORD numSec = fh->NumberOfSections;
                        if (numSec > 0 && numSec <= 48 && secOff + numSec * sizeof(IMAGE_SECTION_HEADER) <= maxSz) {
                            const auto* secs = reinterpret_cast<const IMAGE_SECTION_HEADER*>(base + secOff);
                            for (WORD i = 0; i < numSec; ++i) {
                                if (!signedOk && IsKnownPackerSection(reinterpret_cast<const char*>(secs[i].Name))) {
                                    out.packedOrCrypted = true;
                                    out.exeFlags.push_back("KNOWN_PACKER_SECTION");
                                }
                                // Only inspect executable/code sections (ignore compressed .rsrc/.ndata installer payloads!)
                                bool isExecCode = ((secs[i].Characteristics & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE)) != 0);
                                if (isExecCode && secs[i].SizeOfRawData >= 1024 &&
                                    static_cast<size_t>(secs[i].PointerToRawData) + secs[i].SizeOfRawData <= maxSz) {
                                    size_t sampleLen = (std::min<size_t>)(secs[i].SizeOfRawData, 262144u);
                                    double e = ComputeShannonEntropy(base + secs[i].PointerToRawData, sampleLen);
                                    if (e > out.maxSectionEntropy) out.maxSectionEntropy = e;
                                }
                            }
                            if (out.maxSectionEntropy >= 7.15 && !inWindows && !signedOk) {
                                out.packedOrCrypted = true;
                                out.exeFlags.push_back("HIGH_ENTROPY_CODE_SECTION(>=7.15)");
                            }
                        }
                    }
                    UnmapViewOfFile(base);
                }
                CloseHandle(hMap);
            }
        }
        CloseHandle(hFile);
    }

    int score = 0;
    if (!signedOk && !inWindows) {
        // Never punish clean dev builds/launchers just for being unsigned, fresh, or missing VersionInfo!
        // Fresh timestamp & missing metadata act strictly as multipliers when combined with obfuscation or cheat APIs.
        bool hasCheatSignals = (out.gibberishName || out.packedOrCrypted || !imports.empty());
        if (out.gibberishName)       score += 35;
        if (out.packedOrCrypted)     score += 30;
        if (!imports.empty())        score += (std::min)(40, static_cast<int>(imports.size()) * 14);
        if (hasCheatSignals) {
            if (out.freshBuildStamp)    score += 12;
            if (out.missingVersionMeta) score += 8;
        }
    }
    out.anomalyScore = (std::min)(100, score);

    if (out.anomalyScore >= 55 || (out.gibberishName && (out.packedOrCrypted || !imports.empty())) ||
        (out.packedOrCrypted && !signedOk && !imports.empty())) {
        out.nameBehaviorMismatch = true;
    }
    return out;
}

void EnrichDriverPeAndVulnerability(DriverAuditEntry& entry, const std::wstring& fullPath) {
    if (fullPath.empty()) return;

    HasVersionResource(fullPath, entry.fileVersion);

    HANDLE hFile = CreateFileW(fullPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER fsz{};
        if (GetFileSizeEx(hFile, &fsz) && fsz.QuadPart >= sizeof(IMAGE_DOS_HEADER) && fsz.QuadPart <= 32LL * 1024 * 1024) {
            HANDLE hMap = CreateFileMappingW(hFile, nullptr, PAGE_READONLY, 0, 0, nullptr);
            if (hMap) {
                const auto* base = static_cast<const uint8_t*>(MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 0));
                if (base) {
                    size_t maxSz = static_cast<size_t>(fsz.QuadPart);
                    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
                    if (dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew > 0 &&
                        static_cast<size_t>(dos->e_lfanew) + 24 <= maxSz) {
                        const auto* fh = reinterpret_cast<const IMAGE_FILE_HEADER*>(base + dos->e_lfanew + 4);
                        entry.peTimestamp = fh->TimeDateStamp;
                    }
                    UnmapViewOfFile(base);
                }
                CloseHandle(hMap);
            }
        }
        CloseHandle(hFile);
    }

    std::string lowName = ToLowerAscii(entry.name);
    std::string lowSigner = ToLowerAscii(entry.signerSubject);
    bool isMicrosoft = (lowSigner.find("microsoft") != std::string::npos);

    // Explicit CVE / LOLDrivers list (includes ancient hardware/utility Ring-0 drivers Microsoft HVCI often still allows!)
    static const char* kCveDrivers[] = {
        "pstrip64.sys", "winring0x64.sys", "winring0.sys", "rtcore64.sys", "iqvw64e.sys",
        "dbutil_2_3.sys", "gdrv.sys", "ene.sys", "asrdrv104.sys", "asrdrv106.sys",
        "procexp152.sys", "kprocesshacker.sys", "speedfan.sys", "inpoutx64.sys", "atszio64.sys"
    };
    for (const char* vuln : kCveDrivers) {
        if (lowName.find(vuln) != std::string::npos) {
            entry.flaggedLegacyByovd = true;
            entry.ancientOrCveVulnerable = true;
            entry.vulnerabilityReason = std::string("Known vulnerable signed Ring-0 driver (") + vuln + ") - unsafe even under HVCI";
            return;
        }
    }

    // Heuristic: non-Microsoft signed 3rd-party Ring-0 driver compiled before 2018-01-01 (epoch 1514764800)
    // Often grandfathered in by Microsoft even with HVCI enabled (user-reported pstrip64.sys case!)
    constexpr uint32_t kEpoch2018 = 1514764800u;
    if (!isMicrosoft && entry.peTimestamp > 1000000000u && entry.peTimestamp < kEpoch2018) {
        entry.ancientOrCveVulnerable = true;
        time_t t = static_cast<time_t>(entry.peTimestamp);
        std::tm gmt{};
        gmtime_s(&gmt, &t);
        int year = 1900 + gmt.tm_year;
        entry.vulnerabilityReason = "Ancient 3rd-party Ring-0 driver (PE compile year=" + std::to_string(year) +
                                    ", ver=" + (entry.fileVersion.empty() ? "n/a" : entry.fileVersion) + ") -> disable/update";
    }
}

} // namespace kry
