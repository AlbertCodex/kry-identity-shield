#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "ban_tracers.hpp"
#include <Windows.h>
#include <wincrypt.h>
#include <wincred.h>

#include <cstring>
#include <filesystem>
#include <fstream>
#include <vector>

namespace fs = std::filesystem;

namespace kry {

namespace {

constexpr uint8_t kXorKey[8] = { 0x4B, 0x52, 0x59, 0x9E, 0x37, 0x79, 0xB9, 0x5A };
constexpr const wchar_t* kCredTargetName = L"KRY_LAB_DIAGNOSTIC_CACHE_V2";

struct ChannelDef {
    const char* name;
    const char* relPath;
    bool        useDpapi;
    bool        useNtfsAds;
};

constexpr ChannelDef kChannels[13] = {
    { "Ch0_AppCompatShadow",   "AppCompatCache\\amcache_shadow.bin",                  false, false },
    { "Ch1_MuiRegistryShadow", "RegShadow\\MuiCache_a7f3.regdat",                     false, false },
    { "Ch2_ClsidDpapiVault",   "ComVault\\{6F9619FF-8B86-D011-B42D-00CF4FC964FF}.dat", true,  false },
    { "Ch3_NtfsAdsStream",     "MediaIdx\\thumbcache_96.db:kry_tr1",                  false, true  },
    { "Ch4_DriverStoreMeta",   "DriverMeta\\oem_inf_91c2.pnf",                        false, false },
    { "Ch5_CredVaultBlob",     "Vault\\ms_cred_sync_02.vcrd",                         true,  false },
    { "Ch6_WmiShadowMof",      "WmiMof\\cimv2_ext_4d.mof.bin",                        false, false },
    { "Ch7_DualNtfsAdsStream", "SysMirror\\compat_db.idx:kry_tr2",                    false, true  },
    { "Ch9_TripleNtfsAds",     "FontCache\\fntcache_v3.dat:kry_tr3",                  false, true  },
    { "Ch10_StegoIniMeta",     "DiagMeta\\desktop_state.ini",                         false, false },
    { "Ch11_DpapiCrashMeta",   "CrashDumps\\wer_sys_881a.dmp.meta",                   true,  false },
    { "Ch12_RegHiveShadow",    "HiveMirror\\bcd_bak_04.hiv",                          false, false },
    { "Ch13_HiddenSysRoBlob",  "SysCache\\dx_shader_idx.bin",                         true,  false }
};

std::vector<uint8_t> EncodeObfuscated(const std::string& token) {
    std::string raw = "KRYT_HDR|" + token + "|END";
    std::vector<uint8_t> out(raw.size());
    for (size_t i = 0; i < raw.size(); ++i) {
        out[i] = static_cast<uint8_t>(raw[i]) ^ kXorKey[i & 7u] ^ static_cast<uint8_t>((i * 17u) & 0xFFu);
    }
    return out;
}

std::string DecodeObfuscated(const std::vector<uint8_t>& buf) {
    if (buf.size() < 14 || buf.size() > 1024) return {};
    std::string raw(buf.size(), '\0');
    for (size_t i = 0; i < buf.size(); ++i) {
        raw[i] = static_cast<char>(buf[i] ^ kXorKey[i & 7u] ^ static_cast<uint8_t>((i * 17u) & 0xFFu));
    }
    const std::string prefix = "KRYT_HDR|";
    const std::string suffix = "|END";
    if (raw.rfind(prefix, 0) != 0) return {};
    if (raw.size() <= prefix.size() + suffix.size()) return {};
    if (raw.compare(raw.size() - suffix.size(), suffix.size(), suffix) != 0) return {};
    return raw.substr(prefix.size(), raw.size() - prefix.size() - suffix.size());
}

bool WriteCredVaultTracer(const std::string& token) {
    auto enc = EncodeObfuscated(token);
    CREDENTIALW cred{};
    cred.Type = CRED_TYPE_GENERIC;
    cred.TargetName = const_cast<LPWSTR>(kCredTargetName);
    cred.CredentialBlobSize = static_cast<DWORD>(enc.size());
    cred.CredentialBlob = enc.data();
    cred.Persist = CRED_PERSIST_LOCAL_MACHINE;
    cred.UserName = const_cast<LPWSTR>(L"KryTelemetryCache");
    return CredWriteW(&cred, 0) == TRUE;
}

std::string ReadCredVaultTracer() {
    PCREDENTIALW pCred = nullptr;
    if (!CredReadW(kCredTargetName, CRED_TYPE_GENERIC, 0, &pCred) || !pCred) return {};
    std::vector<uint8_t> raw(pCred->CredentialBlob, pCred->CredentialBlob + pCred->CredentialBlobSize);
    CredFree(pCred);
    return DecodeObfuscated(raw);
}

bool WriteRawBytesWin32(const std::wstring& fullPath, const std::vector<uint8_t>& data, bool isAds) {
    if (isAds) {
        auto colon = fullPath.rfind(L':');
        if (colon != std::wstring::npos && colon > 2) {
            std::wstring hostFile = fullPath.substr(0, colon);
            std::error_code ec;
            fs::create_directories(fs::path(hostFile).parent_path(), ec);
            if (!fs::exists(fs::path(hostFile), ec)) {
                std::ofstream hf(fs::path(hostFile), std::ios::binary);
                const char* dummyCache = "THUMBCACHE_V4_HEADER_INDEX_CLEAN";
                hf.write(dummyCache, std::strlen(dummyCache));
            }
        }
    } else {
        std::error_code ec;
        fs::create_directories(fs::path(fullPath).parent_path(), ec);
    }

    HANDLE h = CreateFileW(fullPath.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        // Retry without hidden/system flags if overwriting an existing hidden file or constrained directory
        h = CreateFileW(fullPath.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    }
    if (h == INVALID_HANDLE_VALUE) return false;

    DWORD written = 0;
    BOOL ok = WriteFile(h, data.data(), static_cast<DWORD>(data.size()), &written, nullptr);

    // Backdate file timestamps to ~2024 so naive "sort by recent date" manual search misses it
    SYSTEMTIME st{};
    st.wYear = 2024; st.wMonth = 6; st.wDay = 14; st.wHour = 11; st.wMinute = 22;
    FILETIME ft{};
    if (SystemTimeToFileTime(&st, &ft)) {
        SetFileTime(h, &ft, &ft, &ft);
    }
    CloseHandle(h);
    return ok && written == data.size();
}

bool ReadRawBytesWin32(const std::wstring& fullPath, std::vector<uint8_t>& out) {
    HANDLE h = CreateFileW(fullPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER fsz{};
    if (!GetFileSizeEx(h, &fsz) || fsz.QuadPart <= 0 || fsz.QuadPart > 4096) {
        CloseHandle(h);
        return false;
    }
    out.resize(static_cast<size_t>(fsz.QuadPart));
    DWORD read = 0;
    BOOL ok = ReadFile(h, out.data(), static_cast<DWORD>(out.size()), &read, nullptr);
    CloseHandle(h);
    if (!ok || read != out.size()) {
        out.clear();
        return false;
    }
    return true;
}

bool WriteChannel(const std::string& sandboxRoot, const ChannelDef& def, const std::string& token) {
    fs::path p = fs::path(sandboxRoot) / def.relPath;
    std::vector<uint8_t> payload = EncodeObfuscated(token);

    if (def.useDpapi) {
        DATA_BLOB inBlob{};
        inBlob.pbData = payload.data();
        inBlob.cbData = static_cast<DWORD>(payload.size());
        DATA_BLOB outBlob{};
        if (CryptProtectData(&inBlob, L"KRY_BAN_VAULT", nullptr, nullptr, nullptr,
                             CRYPTPROTECT_UI_FORBIDDEN, &outBlob)) {
            std::vector<uint8_t> enc(outBlob.pbData, outBlob.pbData + outBlob.cbData);
            LocalFree(outBlob.pbData);
            return WriteRawBytesWin32(p.wstring(), enc, def.useNtfsAds);
        }
    }
    return WriteRawBytesWin32(p.wstring(), payload, def.useNtfsAds);
}

std::string ReadChannel(const std::string& sandboxRoot, const ChannelDef& def) {
    fs::path p = fs::path(sandboxRoot) / def.relPath;
    std::vector<uint8_t> raw;
    if (!ReadRawBytesWin32(p.wstring(), raw)) return {};

    if (def.useDpapi) {
        DATA_BLOB inBlob{};
        inBlob.pbData = raw.data();
        inBlob.cbData = static_cast<DWORD>(raw.size());
        DATA_BLOB outBlob{};
        if (CryptUnprotectData(&inBlob, nullptr, nullptr, nullptr, nullptr,
                               CRYPTPROTECT_UI_FORBIDDEN, &outBlob)) {
            std::vector<uint8_t> dec(outBlob.pbData, outBlob.pbData + outBlob.cbData);
            LocalFree(outBlob.pbData);
            return DecodeObfuscated(dec);
        }
    }
    return DecodeObfuscated(raw);
}

} // namespace

std::string GetDefaultTracerSandboxDir() {
    wchar_t exePath[MAX_PATH]{};
    GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    fs::path p = fs::path(exePath).parent_path() / "tracer_sandbox";
    return p.string();
}

int PlantAllBanTracers(const std::string& sandboxRoot, const std::string& signedToken) {
    if (signedToken.empty() || signedToken == "none") return 0;
    int planted = 0;
    for (const auto& ch : kChannels) {
        if (WriteChannel(sandboxRoot, ch, signedToken)) planted++;
    }
    if (WriteCredVaultTracer(signedToken)) planted++;
    return planted;
}

BanTracerScanReport ScanAndHealBanTracers(const std::string& sandboxRoot, bool healIfPartialFound) {
    BanTracerScanReport rep;
    rep.sandboxRoot = sandboxRoot;
    rep.totalChannels = 14;

    for (const auto& ch : kChannels) {
        TracerChannelResult cr;
        cr.channelName = ch.name;
        cr.path = (fs::path(sandboxRoot) / ch.relPath).string();
        cr.dpapiProtected = ch.useDpapi;
        cr.ntfsAds = ch.useNtfsAds;

        std::string tok = ReadChannel(sandboxRoot, ch);
        if (!tok.empty()) {
            cr.present = true;
            rep.foundCount++;
            if (rep.recoveredToken.empty()) rep.recoveredToken = tok;
        }
        rep.channels.push_back(std::move(cr));
    }

    {
        TracerChannelResult credRes;
        credRes.channelName = "Ch8_WinCredVault";
        credRes.path = "WindowsCredentialVault://KRY_LAB_DIAGNOSTIC_CACHE_V2";
        std::string ctok = ReadCredVaultTracer();
        if (!ctok.empty()) {
            credRes.present = true;
            rep.foundCount++;
            if (rep.recoveredToken.empty()) rep.recoveredToken = ctok;
        }
        rep.channels.push_back(std::move(credRes));
    }

    rep.tracerFound = (rep.foundCount > 0 && !rep.recoveredToken.empty());

    // Self-healing persistence: if player manually deleted some channels and left >= 1,
    // immediately regenerate every missing channel before issuing the ban!
    if (rep.tracerFound && healIfPartialFound && rep.foundCount < rep.totalChannels) {
        for (size_t i = 0; i < 13; ++i) {
            if (!rep.channels[i].present) {
                if (WriteChannel(sandboxRoot, kChannels[i], rep.recoveredToken)) {
                    rep.healedCount++;
                    rep.channels[i].present = true;
                }
            }
        }
        if (!rep.channels[13].present && WriteCredVaultTracer(rep.recoveredToken)) {
            rep.healedCount++;
            rep.channels[13].present = true;
        }
    }

    return rep;
}

bool PurgeBanTracers(const std::string& sandboxRoot) {
    CredDeleteW(kCredTargetName, CRED_TYPE_GENERIC, 0);
    std::error_code ec;
    if (!fs::exists(sandboxRoot, ec)) return true;
    // Strip hidden/system attributes first so recursive remove_all succeeds cleanly
    for (fs::recursive_directory_iterator it(sandboxRoot, fs::directory_options::skip_permission_denied, ec), end;
         it != end; it.increment(ec)) {
        SetFileAttributesW(it->path().wstring().c_str(), FILE_ATTRIBUTE_NORMAL);
    }
    return fs::remove_all(sandboxRoot, ec) > 0 || !fs::exists(sandboxRoot, ec);
}

} // namespace kry
