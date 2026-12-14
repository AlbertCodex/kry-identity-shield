#pragma once
/*
 * KRY Identity Shield 1.0 - Header-Only C++17/20 RAII SDK Wrapper
 * ---------------------------------------------------------------
 * Designed for drop-in integration into:
 *   - Game clients paired with Free EAC / BattlEye / custom anti-cheat
 *   - B2B desktop SaaS, AI launchers, and cloud-gaming anti-abuse clients
 *
 * Supports linking directly against KRY_AntiSpoof.lib (default) OR zero-link
 * dynamic loading via LoadLibraryA when KRY_SHIELD_DYNAMIC_LOAD is defined.
 */

#include "../../include/kry_antispoof_sdk.h"

#include <cstdint>
#include <stdexcept>
#include <string>

#if defined(KRY_SHIELD_DYNAMIC_LOAD) && defined(_WIN32)
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <Windows.h>
#endif

namespace kry::shield {

enum class Preset : int {
    Relaxed     = KRY_AS_RELAXED,
    Balanced    = KRY_AS_BALANCED,
    Competitive = KRY_AS_COMPETITIVE,
    Hardcore    = KRY_AS_HARDCORE
};

enum class Decision : int {
    Allow              = KRY_DECISION_ALLOW,
    ShadowWatch        = KRY_DECISION_SHADOW_WATCH,
    GateRemediate      = KRY_DECISION_GATE_REMEDIATE,
    GateDisableSpoofer = KRY_DECISION_GATE_DISABLE_SPOOFER,
    BlockReIdOrBan     = KRY_DECISION_BLOCK_REID_OR_BAN,
    Error              = KRY_DECISION_ERROR,
    GateExitVm         = KRY_DECISION_GATE_EXIT_VM,
    GateExitCloudPc    = KRY_DECISION_GATE_EXIT_CLOUD_PC
};

struct Config {
    Preset      preset             = Preset::Competitive;
    bool        requireUserConsent = true;
    std::string tracerSandboxDir;
    uint32_t    moduleMask         = KRY_MOD_ALL;
    std::string tenantSalt;
    bool        shadowObserveOnly  = false;

    static Config ShadowPilot(const std::string& tenant = {}) {
        Config c;
        c.preset = Preset::Competitive;
        c.requireUserConsent = true;
        c.tenantSalt = tenant;
        c.shadowObserveOnly = true; // Dry-run: always returns Allow, logs telemetry only
        return c;
    }

    static Config AntiCheatCompanion(Preset p = Preset::Competitive, const std::string& tenant = {}) {
        Config c;
        c.preset = p;
        c.requireUserConsent = true;
        c.tenantSalt = tenant;
        c.shadowObserveOnly = false;
        return c;
    }

    static Config B2BAntiAbuse(const std::string& tenant = {}) {
        Config c;
        c.preset = Preset::Balanced;
        c.requireUserConsent = true;
        c.tenantSalt = tenant;
        c.shadowObserveOnly = false;
        return c;
    }
};

struct AuditResult {
    KryAsAuditSummary raw{};
    std::string       json;

    int         trustScore() const { return raw.trustScore; }
    bool        spooferDetected() const { return raw.spooferDetected != 0; }
    bool        isGuestVm() const { return raw.isGuestVm != 0; }
    bool        isCloudPc() const { return raw.isCloudOrRemotePc != 0; }
    int         apiHooksDetected() const { return raw.apiHooksDetected; }
    int         atlasContradictions() const { return raw.atlasContradictions; }
    std::string compositeHardwareId() const { return raw.compositeHardwareId; }
    std::string guestVmType() const { return raw.guestVmType; }
    std::string boardOem() const { return raw.boardOem; }
    std::string primaryReason() const { return raw.primaryReason; }
};

struct ServerVerdict {
    Decision    decision   = Decision::Error;
    int         exitCode   = 1;
    int         trustScore = 0;
    std::string summary;

    bool isAllowed() const {
        return decision == Decision::Allow || decision == Decision::ShadowWatch;
    }
    bool isSoftGateNoBan() const {
        return decision == Decision::GateRemediate ||
               decision == Decision::GateDisableSpoofer ||
               decision == Decision::GateExitVm ||
               decision == Decision::GateExitCloudPc;
    }
    bool isConfirmedBlock() const {
        return decision == Decision::BlockReIdOrBan;
    }
};

class Client {
public:
    explicit Client(const Config& cfg = Config::AntiCheatCompanion()
#if defined(KRY_SHIELD_DYNAMIC_LOAD) && defined(_WIN32)
                    , const std::string& dllPath = "KRY_AntiSpoof.dll"
#endif
    ) {
#if defined(KRY_SHIELD_DYNAMIC_LOAD) && defined(_WIN32)
        hMod_ = LoadLibraryA(dllPath.c_str());
        if (!hMod_) {
            throw std::runtime_error("KRY Identity Shield: failed to load " + dllPath);
        }
        fnGetVersion_   = reinterpret_cast<FnGetVer>(GetProcAddress(hMod_, "KryAsGetVersionString"));
        fnInit_         = reinterpret_cast<FnInit>(GetProcAddress(hMod_, "KryAsInit"));
        fnCollect_      = reinterpret_cast<FnCollect>(GetProcAddress(hMod_, "KryAsCollectAudit"));
        fnVerify_       = reinterpret_cast<FnVerify>(GetProcAddress(hMod_, "KryAsVerifyWithServer"));
        fnFormatJson_   = reinterpret_cast<FnFormatJson>(GetProcAddress(hMod_, "KryAsFormatAuditJson"));
        fnDecisionName_ = reinterpret_cast<FnDecisionName>(GetProcAddress(hMod_, "KryAsDecisionName"));
        if (!fnInit_ || !fnCollect_ || !fnVerify_ || !fnFormatJson_) {
            FreeLibrary(hMod_);
            hMod_ = nullptr;
            throw std::runtime_error("KRY Identity Shield: missing required exports in " + dllPath);
        }
#endif
        KryAsConfig c{};
        c.preset             = static_cast<KryAsPreset>(cfg.preset);
        c.requireUserConsent = cfg.requireUserConsent ? 1 : 0;
        c.tracerSandboxDir   = cfg.tracerSandboxDir.empty() ? nullptr : cfg.tracerSandboxDir.c_str();
        c.moduleMask         = cfg.moduleMask;
        c.tenantSalt         = cfg.tenantSalt.empty() ? nullptr : cfg.tenantSalt.c_str();
        c.shadowObserveOnly  = cfg.shadowObserveOnly ? 1 : 0;

        int ok = CallInit(&c);
        if (!ok) {
            throw std::runtime_error("KRY Identity Shield: KryAsInit failed");
        }
    }

    ~Client() {
#if defined(KRY_SHIELD_DYNAMIC_LOAD) && defined(_WIN32)
        if (hMod_) {
            FreeLibrary(hMod_);
            hMod_ = nullptr;
        }
#endif
    }

    Client(const Client&) = delete;
    Client& operator=(const Client&) = delete;

    std::string version() const {
#if defined(KRY_SHIELD_DYNAMIC_LOAD) && defined(_WIN32)
        return fnGetVersion_ ? std::string(fnGetVersion_()) : std::string(KRY_SHIELD_VERSION_STRING);
#else
        return KryAsGetVersionString();
#endif
    }

    AuditResult collectLocalAudit() const {
        AuditResult res;
        if (!CallCollect(&res.raw)) {
            throw std::runtime_error("KRY Identity Shield: KryAsCollectAudit failed");
        }
        char buf[4096]{};
        if (CallFormatJson(&res.raw, buf, static_cast<int>(sizeof(buf))) > 0) {
            res.json = buf;
        }
        return res;
    }

    ServerVerdict verifyWithServer(const std::string& host,
                                   int port,
                                   const std::string& accountId,
                                   bool userConsent = true,
                                   int heartbeatSeconds = 3) const {
        KryAsServerVerdict v{};
        CallVerify(host.c_str(), port, accountId.c_str(), userConsent ? 1 : 0, heartbeatSeconds, &v);
        ServerVerdict out;
        out.decision   = static_cast<Decision>(v.decision);
        out.exitCode   = v.exitCode;
        out.trustScore = v.trustScore;
        out.summary    = v.summary;
        return out;
    }

    std::string decisionName(Decision d) const {
#if defined(KRY_SHIELD_DYNAMIC_LOAD) && defined(_WIN32)
        return fnDecisionName_ ? std::string(fnDecisionName_(static_cast<KryAsDecision>(d))) : "UNKNOWN";
#else
        return KryAsDecisionName(static_cast<KryAsDecision>(d));
#endif
    }

private:
#if defined(KRY_SHIELD_DYNAMIC_LOAD) && defined(_WIN32)
    using FnGetVer       = const char* (*)();
    using FnInit         = int (*)(const KryAsConfig*);
    using FnCollect      = int (*)(KryAsAuditSummary*);
    using FnVerify       = int (*)(const char*, int, const char*, int, int, KryAsServerVerdict*);
    using FnFormatJson   = int (*)(const KryAsAuditSummary*, char*, int);
    using FnDecisionName = const char* (*)(KryAsDecision);

    HMODULE        hMod_           = nullptr;
    FnGetVer       fnGetVersion_   = nullptr;
    FnInit         fnInit_         = nullptr;
    FnCollect      fnCollect_      = nullptr;
    FnVerify       fnVerify_       = nullptr;
    FnFormatJson   fnFormatJson_   = nullptr;
    FnDecisionName fnDecisionName_ = nullptr;

    int CallInit(const KryAsConfig* c) const { return fnInit_(c); }
    int CallCollect(KryAsAuditSummary* s) const { return fnCollect_(s); }
    int CallVerify(const char* h, int p, const char* a, int u, int s, KryAsServerVerdict* v) const {
        return fnVerify_(h, p, a, u, s, v);
    }
    int CallFormatJson(const KryAsAuditSummary* s, char* b, int cap) const { return fnFormatJson_(s, b, cap); }
#else
    int CallInit(const KryAsConfig* c) const { return KryAsInit(c); }
    int CallCollect(KryAsAuditSummary* s) const { return KryAsCollectAudit(s); }
    int CallVerify(const char* h, int p, const char* a, int u, int s, KryAsServerVerdict* v) const {
        return KryAsVerifyWithServer(h, p, a, u, s, v);
    }
    int CallFormatJson(const KryAsAuditSummary* s, char* b, int cap) const { return KryAsFormatAuditJson(s, b, cap); }
#endif
};

} // namespace kry::shield
