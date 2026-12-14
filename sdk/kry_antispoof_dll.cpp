#define KRY_ANTISPOOF_EXPORTS
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include "../include/kry_antispoof_sdk.h"
#include "../include/kry_protocol.hpp"
#include "../core/hw_attestation.hpp"
#include "../core/env_sensor.hpp"
#include "../core/usermode_shield.hpp"
#include "../core/usermode_xray.hpp"
#include "../core/deep_identity.hpp"
#include "../core/forensics_v5.hpp"
#include "../core/deep_earth_v6.hpp"
#include "../core/vm_and_os_persistence.hpp"
#include "../core/apex_predator_v7.hpp"
#include "../core/quantum_bus_net_v75.hpp"
#include "../core/human_passport_v8.hpp"
#include "../core/raw_kinematics_v9.hpp"
#include "../core/silicon_abyss_v11.hpp"
#include "../core/atlas_v12.hpp"
#include "../core/kry_decoy_labyrinth.hpp"
#include "../core/anti_spoofer.hpp"
#include "../core/trust_engine.hpp"
#include "../core/ban_tracers.hpp"
#include "../core/live_session.hpp"

#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>

namespace {

std::mutex g_sdkMtx;
kry::AggressivenessPolicy g_policy = kry::MakePresetPolicy(kry::AggressivenessLevel::Competitive);
std::string g_tracerDir;
uint32_t g_moduleMask = 0; // 0 = KRY_MOD_ALL
bool g_shadowObserveOnly = false;
bool g_inited = false;

bool ModEnabled(uint32_t mask, uint32_t bit) {
    return (mask == 0u) || ((mask & bit) != 0u);
}

void CopyStr(char* dst, size_t cap, const std::string& s) {
    if (!dst || cap == 0) return;
    size_t n = (s.size() < cap - 1) ? s.size() : (cap - 1);
    std::memcpy(dst, s.data(), n);
    dst[n] = '\0';
}

kry::AggressivenessLevel MapPreset(KryAsPreset p) {
    switch (p) {
        case KRY_AS_RELAXED:     return kry::AggressivenessLevel::Relaxed;
        case KRY_AS_BALANCED:    return kry::AggressivenessLevel::Balanced;
        case KRY_AS_COMPETITIVE: return kry::AggressivenessLevel::Competitive;
        case KRY_AS_HARDCORE:    return kry::AggressivenessLevel::Hardcore;
    }
    return kry::AggressivenessLevel::Competitive;
}

} // namespace

extern "C" {

KRY_AS_API const char* KryAsGetVersionString(void) {
    return KRY_SHIELD_VERSION_STRING;
}

KRY_AS_API int KryAsGetVersionPacked(void) {
    return KRY_SHIELD_VERSION_PACKED;
}

KRY_AS_API void KryAsDefaultConfig(KryAsConfig* outCfg) {
    if (!outCfg) return;
    std::memset(outCfg, 0, sizeof(*outCfg));
    outCfg->preset = KRY_AS_COMPETITIVE;
    outCfg->requireUserConsent = 1;
    outCfg->tracerSandboxDir = nullptr;
    outCfg->moduleMask = KRY_MOD_ALL;
    outCfg->tenantSalt = nullptr;
    outCfg->shadowObserveOnly = 0;
}

KRY_AS_API const char* KryAsDecisionName(KryAsDecision decision) {
    switch (decision) {
        case KRY_DECISION_ALLOW:                return "ALLOW";
        case KRY_DECISION_SHADOW_WATCH:         return "SHADOW_WATCH";
        case KRY_DECISION_GATE_REMEDIATE:       return "GATE_REMEDIATE";
        case KRY_DECISION_GATE_DISABLE_SPOOFER: return "GATE_DISABLE_SPOOFER";
        case KRY_DECISION_BLOCK_REID_OR_BAN:    return "BLOCK_REID_OR_BAN";
        case KRY_DECISION_GATE_EXIT_VM:         return "GATE_EXIT_VM";
        case KRY_DECISION_GATE_EXIT_CLOUD_PC:   return "GATE_EXIT_CLOUD_PC";
        default:                                return "ERROR";
    }
}

KRY_AS_API int KryAsInit(const KryAsConfig* cfg) {
    std::lock_guard<std::mutex> lk(g_sdkMtx);
    if (cfg) {
        g_policy = kry::MakePresetPolicy(MapPreset(cfg->preset));
        g_tracerDir = (cfg->tracerSandboxDir && cfg->tracerSandboxDir[0]) ? cfg->tracerSandboxDir : "";
        g_moduleMask = cfg->moduleMask;
        g_shadowObserveOnly = (cfg->shadowObserveOnly != 0);
    } else {
        g_policy = kry::MakePresetPolicy(kry::AggressivenessLevel::Competitive);
        g_tracerDir.clear();
        g_moduleMask = 0;
        g_shadowObserveOnly = false;
    }
    g_inited = true;
    (void)kry::decoy::InvokeDecoyLabyrinthGuard(0x4B52593131ULL ^ static_cast<uint64_t>(g_moduleMask));
    return 1;
}

KRY_AS_API int KryAsCollectAudit(KryAsAuditSummary* outSummary) {
    if (!outSummary) return 0;
    std::memset(outSummary, 0, sizeof(*outSummary));

    kry::AggressivenessPolicy pol;
    uint32_t modMask = 0;
    {
        std::lock_guard<std::mutex> lk(g_sdkMtx);
        if (!g_inited) {
            g_policy = kry::MakePresetPolicy(kry::AggressivenessLevel::Competitive);
            g_inited = true;
        }
        pol = g_policy;
        modMask = g_moduleMask;
    }

    auto att     = kry::CollectPlatformAttestation();
    auto devices = kry::CollectHardwareTopologyGraph();
    auto drivers = kry::AuditLoadedKernelDrivers();
    auto netInfo = kry::AuditNetworkAdapters();
    auto shield  = kry::CollectUserModeShield(false);
    auto anti    = kry::CollectAntiSpooferReport(att, devices, drivers, {}, shield);
    kry::CollectUserFirst30XRay(shield, anti, att);
    kry::CollectDeepIdentityTelemetry(anti, att, devices);
    kry::CollectForensicsV5Telemetry(anti);
    if (ModEnabled(modMask, KRY_MOD_DEEP_EARTH))      kry::CollectDeepEarthV6Telemetry(anti);
    if (ModEnabled(modMask, KRY_MOD_GUEST_VM) || ModEnabled(modMask, KRY_MOD_SCORCHED_OS))
                                                      kry::CollectVmAndOsPersistenceV65(anti, att, devices);
    if (ModEnabled(modMask, KRY_MOD_ANTI_DMA) || ModEnabled(modMask, KRY_MOD_ANTI_CLOUD_PC))
                                                      kry::CollectApexPredatorV7Telemetry(anti, att, devices);
    if (ModEnabled(modMask, KRY_MOD_QUANTUM_BUS_NET)) kry::CollectQuantumBusAndNetPhysicsV75(anti);
    if (ModEnabled(modMask, KRY_MOD_HUMAN_PASSPORT))     kry::CollectHumanBehavioralDnaV8(anti);
    if (ModEnabled(modMask, KRY_MOD_RAW_KINEMATICS))     kry::CollectRawKinematicsAndHidSyncV9(anti, 120);
    if (ModEnabled(modMask, KRY_MOD_SILICON_ABYSS_V11))  kry::CollectSiliconAbyssV11(anti, att);
    if (ModEnabled(modMask, KRY_MOD_HARDWARE_ATLAS_V12)) kry::CollectHardwareAtlasV12(anti, att, devices);

    kry::TelemetryBundle b;
    b.attestation = att;
    b.devices     = devices;
    b.drivers     = drivers;
    b.network     = netInfo;
    b.shield      = shield;
    b.antiSpoofer = anti;

    kry::TrustEngine eng(pol);
    auto sc = eng.EvaluateScore(b);

    outSummary->trustScore             = sc.totalScore;
    outSummary->spooferDetected        = anti.spooferDetected ? 1 : 0;
    outSummary->hypervisorOrVmRisk     = att.hv.hvRiskScore;
    outSummary->tpmHardwarePresent     = anti.tpmEkReadable ? 1 : 0;
    outSummary->tpmEkCaPinned          = anti.tpmEkCertCaPinned ? 1 : 0;
    outSummary->pcieSlotCount          = anti.pcieSlotCount;
    outSummary->acpiTableCount         = anti.acpiDirTableCount;
    outSummary->hidFleetCount          = anti.hidFleetCount;
    outSummary->audioEndpointCount     = anti.audioHwEndpointCount;
    outSummary->deviceLedgerTokenCount = static_cast<int>(anti.uniqueDeviceLedgerTokens.size());
    outSummary->moduleStompTampered    = anti.moduleStompTampered;
    outSummary->sleepObfSuspects       = anti.sleepObfSuspects;
    outSummary->isGuestVm              = anti.isGuestVm ? 1 : 0;
    outSummary->osBirthAnchorsCollected= anti.osBirthAnchorsCollected;
    outSummary->dmaRiskScore           = anti.dmaRiskScore;
    outSummary->isCloudOrRemotePc      = anti.isCloudOrRemotePc ? 1 : 0;
    outSummary->loaderPaleoScore       = anti.loaderPaleoScore;
    outSummary->memTripwireTripped     = anti.memTripwirePagesTripped;
    outSummary->vpnSplitRouteDetected  = anti.vpnSplitRouteDetected ? 1 : 0;
    outSummary->hidDualInjectionSuspected = anti.hidDualInjectionSuspected ? 1 : 0;
    outSummary->dramRowMissNs          = anti.dramRowMissNs;
    outSummary->nvme4kP50Us            = anti.nvme4kP50Us;
    outSummary->bioMotorStability      = anti.bioMotorStability;
    outSummary->dmaBusJitterRatio      = anti.dmaBusJitterRatio;
    outSummary->humanMotorMaturity     = anti.humanMotorMaturity;
    outSummary->tremor8To12HzRatio     = anti.tremor8To12HzRatio;

    CopyStr(outSummary->compositeHardwareId, sizeof(outSummary->compositeHardwareId), anti.compositeHardwareGraphHash);
    CopyStr(outSummary->dramSiliconHash, sizeof(outSummary->dramSiliconHash), anti.dramSiliconHash);
    CopyStr(outSummary->nvmeCurveHash, sizeof(outSummary->nvmeCurveHash), anti.nvmeCurveHash);
    CopyStr(outSummary->siliconPuf4Hash, sizeof(outSummary->siliconPuf4Hash), anti.siliconPuf4CrystalHash);
    CopyStr(outSummary->guestVmType, sizeof(outSummary->guestVmType), anti.guestVmType);
    CopyStr(outSummary->humanBehavDigest, sizeof(outSummary->humanBehavDigest), anti.humanBehavDigest);
    CopyStr(outSummary->hidCrystalSyncHash, sizeof(outSummary->hidCrystalSyncHash), anti.hidCrystalSyncHash);
    CopyStr(outSummary->lowestCategory, sizeof(outSummary->lowestCategory), sc.lowestCategoryName);
    CopyStr(outSummary->primaryReason, sizeof(outSummary->primaryReason),
            anti.mismatchReasons.empty() ? "CLEAN_HARDWARE" : anti.mismatchReasons[0]);
    outSummary->apiHooksDetected    = anti.v12ApisInlineHooked;
    outSummary->atlasContradictions = anti.v12ContradictionCount;
    CopyStr(outSummary->boardOem, sizeof(outSummary->boardOem),
            anti.v12DetectedBoardOem.empty() ? "Unknown" : anti.v12DetectedBoardOem);
    return 1;
}

KRY_AS_API int KryAsVerifyWithServer(const char* host,
                                     int port,
                                     const char* accountId,
                                     int userConsent,
                                     int heartbeatSeconds,
                                     KryAsServerVerdict* outVerdict) {
    if (!outVerdict) return 0;
    std::memset(outVerdict, 0, sizeof(*outVerdict));
    if (!userConsent) {
        outVerdict->decision = KRY_DECISION_ERROR;
        outVerdict->exitCode = 1;
        CopyStr(outVerdict->summary, sizeof(outVerdict->summary), "USER_CONSENT_REQUIRED");
        return 0;
    }

    kry::LiveSessionConfig cfg;
    bool shadowOnly = false;
    {
        std::lock_guard<std::mutex> lk(g_sdkMtx);
        cfg.policy = g_policy;
        cfg.tracerSandboxDir = g_tracerDir;
        shadowOnly = g_shadowObserveOnly;
    }
    cfg.host    = (host && host[0]) ? host : "127.0.0.1";
    cfg.port    = (port > 0) ? port : 47777;
    cfg.account = (accountId && accountId[0]) ? accountId : "ClientAccount";
    cfg.consent = true;
    cfg.seconds = (heartbeatSeconds > 0) ? heartbeatSeconds : 3;

    auto att     = kry::CollectPlatformAttestation();
    auto devices = kry::CollectHardwareTopologyGraph();
    auto drivers = kry::AuditLoadedKernelDrivers();
    auto netInfo = kry::AuditNetworkAdapters();
    auto shield  = kry::CollectUserModeShield(false);
    auto anti    = kry::CollectAntiSpooferReport(att, devices, drivers, {}, shield);
    kry::CollectUserFirst30XRay(shield, anti, att);
    kry::CollectDeepIdentityTelemetry(anti, att, devices);
    kry::CollectForensicsV5Telemetry(anti);
    kry::CollectDeepEarthV6Telemetry(anti);
    kry::CollectVmAndOsPersistenceV65(anti, att, devices);
    kry::CollectApexPredatorV7Telemetry(anti, att, devices);
    kry::CollectQuantumBusAndNetPhysicsV75(anti);
    kry::CollectHumanBehavioralDnaV8(anti);
    kry::CollectRawKinematicsAndHidSyncV9(anti, 120);
    kry::CollectSiliconAbyssV11(anti, att);
    kry::CollectHardwareAtlasV12(anti, att, devices);

    kry::TelemetryBundle b;
    b.attestation = att;
    b.devices     = devices;
    b.drivers     = drivers;
    b.network     = netInfo;
    b.shield      = shield;
    b.antiSpoofer = anti;
    kry::TrustEngine eng(cfg.policy);
    auto sc = eng.EvaluateScore(b);
    cfg.localTrustScore = sc.totalScore;
    cfg.worstDeviceTrust = sc.deviceWorstScore;
    cfg.lowestCategory = sc.lowestCategoryName;

    int rc = kry::RunLiveSession(cfg, att, anti);
    outVerdict->exitCode   = rc;
    outVerdict->trustScore = sc.totalScore;
    if (shadowOnly) {
        outVerdict->decision = KRY_DECISION_ALLOW;
        CopyStr(outVerdict->summary, sizeof(outVerdict->summary),
                std::string("SHADOW_OBSERVE_ONLY_ALLOW(wouldBeRc=") + std::to_string(rc) + ")");
        return 1;
    }
    if (rc == 0) {
        outVerdict->decision = KRY_DECISION_ALLOW;
        CopyStr(outVerdict->summary, sizeof(outVerdict->summary), "ATTESTED_ALLOW");
    } else if (rc == 2 || rc == 3) {
        outVerdict->decision = KRY_DECISION_BLOCK_REID_OR_BAN;
        CopyStr(outVerdict->summary, sizeof(outVerdict->summary), "BLOCKED_CONFIRMED_EVASION_OR_TAMPER");
    } else if (rc == 4 || rc == 5) {
        outVerdict->decision = KRY_DECISION_GATE_DISABLE_SPOOFER;
        CopyStr(outVerdict->summary, sizeof(outVerdict->summary), "GATE_DISABLE_SPOOFER_OR_REMEDIATE_NO_BAN");
    } else if (rc == 6) {
        outVerdict->decision = KRY_DECISION_GATE_EXIT_VM;
        CopyStr(outVerdict->summary, sizeof(outVerdict->summary), "GATE_EXIT_VM_NO_BAN");
    } else if (rc == 7) {
        outVerdict->decision = KRY_DECISION_GATE_EXIT_CLOUD_PC;
        CopyStr(outVerdict->summary, sizeof(outVerdict->summary), "GATE_EXIT_CLOUD_PC_NO_BAN");
    } else {
        outVerdict->decision = KRY_DECISION_ERROR;
        CopyStr(outVerdict->summary, sizeof(outVerdict->summary), "SERVER_UNREACHABLE_OR_ERROR");
    }
    return 1;
}

KRY_AS_API int KryAsScanPostBanTracers(int* outFoundCount, int* outTotalChannels) {
    std::string dir;
    {
        std::lock_guard<std::mutex> lk(g_sdkMtx);
        dir = g_tracerDir.empty() ? kry::GetDefaultTracerSandboxDir() : g_tracerDir;
    }
    auto rep = kry::ScanAndHealBanTracers(dir, false);
    if (outFoundCount) *outFoundCount = rep.foundCount;
    if (outTotalChannels) *outTotalChannels = rep.totalChannels;
    return 1;
}

KRY_AS_API int KryAsPurgePostBanTracers(void) {
    std::string dir;
    {
        std::lock_guard<std::mutex> lk(g_sdkMtx);
        dir = g_tracerDir.empty() ? kry::GetDefaultTracerSandboxDir() : g_tracerDir;
    }
    return kry::PurgeBanTracers(dir) ? 1 : 0;
}

KRY_AS_API int KryAsFormatAuditJson(const KryAsAuditSummary* sum, char* outBuf, int bufCap) {
    if (!sum || !outBuf || bufCap <= 0) return 0;
    int n = std::snprintf(
        outBuf, static_cast<size_t>(bufCap),
        "{\"trustScore\":%d,\"spooferDetected\":%d,\"hvRisk\":%d,\"tpmPresent\":%d,"
        "\"pcieSlots\":%d,\"acpiTables\":%d,\"hidFleet\":%d,\"audioHw\":%d,\"deviceTokens\":%d,"
        "\"dramRowNs\":%.1f,\"nvme4kP50Us\":%.1f,\"modStomp\":%d,\"sleepObf\":%d,"
        "\"isGuestVm\":%d,\"guestVmType\":\"%s\",\"osBirthAnchors\":%d,"
        "\"dmaRisk\":%d,\"isCloudPc\":%d,\"loaderPaleo\":%d,"
        "\"memTripwire\":%d,\"vpnSplit\":%d,\"busJitter\":%.2f,"
        "\"humanMaturity\":%.2f,\"humanBehavDigest\":\"%s\","
        "\"hidDualInject\":%d,\"tremor8To12Hz\":%.2f,\"hidSync\":\"%s\","
        "\"apiHooks\":%d,\"atlasContra\":%d,\"boardOem\":\"%s\","
        "\"bioStability\":%.2f,\"lowestCategory\":\"%s\",\"reason\":\"%s\"}",
        sum->trustScore, sum->spooferDetected, sum->hypervisorOrVmRisk, sum->tpmHardwarePresent,
        sum->pcieSlotCount, sum->acpiTableCount, sum->hidFleetCount, sum->audioEndpointCount,
        sum->deviceLedgerTokenCount, sum->dramRowMissNs, sum->nvme4kP50Us,
        sum->moduleStompTampered, sum->sleepObfSuspects,
        sum->isGuestVm, sum->guestVmType, sum->osBirthAnchorsCollected,
        sum->dmaRiskScore, sum->isCloudOrRemotePc, sum->loaderPaleoScore,
        sum->memTripwireTripped, sum->vpnSplitRouteDetected, sum->dmaBusJitterRatio,
        sum->humanMotorMaturity, sum->humanBehavDigest,
        sum->hidDualInjectionSuspected, sum->tremor8To12HzRatio, sum->hidCrystalSyncHash,
        sum->apiHooksDetected, sum->atlasContradictions, sum->boardOem,
        sum->bioMotorStability,
        sum->lowestCategory, sum->primaryReason);
    return (n > 0 && n < bufCap) ? n : 0;
}

} // extern "C"
