#pragma once
#include "../include/kry_protocol.hpp"
#include "kernel_bridge.hpp"
#include <string>
#include <vector>

namespace kry {

struct TelemetryBundle {
    AttestationStatus             attestation;
    std::vector<DeviceNode>       devices;
    std::vector<DriverAuditEntry> drivers;
    std::vector<OverlayFinding>   overlays;
    std::vector<EnvBinaryFinding> envBinaries;
    std::vector<EnvBinaryFinding> runningProcesses;
    NetworkAuditInfo              network;
    InputAuditInfo                input;
    UserModeShieldInfo            shield;
    AntiSpooferReport             antiSpoofer;
    KernelXRayStatus              kernelXray;
    int                           gameTrapBreaches = 0;
    bool                          watermarkTampered = false;
    bool                          secondhandHardwareHistory = false;
};

AggressivenessPolicy MakePresetPolicy(AggressivenessLevel lvl);
AggressivenessLevel  ParseAggressivenessLevel(const std::string& name);
bool                 LoadPolicyFromIni(const std::string& path, AggressivenessPolicy& out);
bool                 SavePolicyToIni(const std::string& path, const AggressivenessPolicy& p);

class TrustEngine {
public:
    explicit TrustEngine(const AggressivenessPolicy& policy = MakePresetPolicy(AggressivenessLevel::Competitive))
        : policy_(policy) {}

    void SetPolicy(const AggressivenessPolicy& policy) { policy_ = policy; }
    const AggressivenessPolicy& Policy() const { return policy_; }

    TrustScoreBreakdown EvaluateScore(const TelemetryBundle& t) const;
    PolicyDecision      DecidePolicy(const TelemetryBundle& t, const TrustScoreBreakdown& score, uint32_t sessionSeed) const;

private:
    AggressivenessPolicy policy_;
};

struct RealtimeBeatSignal {
    bool   ntApiSplit = false;
    bool   hiveGenealogy = false;
    int    driversAdded = 0;
    int    macOrGwChanged = 0;
    int    hwWmiChanged = 0;
    int    usbDelta = 0;
    int    clkDrift = 0;
    int    scrutinyHandles = 0;
    int    sdkPrivExec = 0;
    int    sdkInputAnom = 0;
    int    sdkOverlays = 0;
    double mlSpoofProb = 0.0;
    bool   vpnActive = false;
    int    subnetBans = 0;
    // Ring-0 X-Ray real-time signals (zero when pure Ring-3 mode)
    int    r0ObStripped = 0;
    int    r0ObThreadStripped = 0;
    int    r0UnbackedThreads = 0;
    int    r0NmiUnbackedRip = 0;
    int    r0IrpHooked = 0;
    int    r0InlineDetour = 0;
    int    r0RemoteThreads = 0;
    int    r0GameRwx = 0;
    int    r0ByovdLoads = 0;
    int    r0DseTamper = 0;
    int    r0KdDebugger = 0;
    int    r0PcieDmaRisk = 0;
    int    r0HvCycles = 0;
    int    r0SelfTamper = 0;
    int    r0FltBlocked = 0;
    int    r0FltDrop = 0;
    int    r0HwTruthMismatch = 0;
    // User-First 3.0 pure Ring-3 X-Ray & OOD Foundation signals
    int    uf30EtwBlinded = 0;
    int    uf30HydraHits = 0;
    int    uf30RopViolations = 0;
    double uf30ExtGpuUtil = 0.0;
    int    uf30HidComBridge = 0;
    int    uf30FossilWiped = 0;
    double mlOodEnergy = 0.0;
};

struct RealtimeTrustSnapshot {
    int         totalTrust = 100;
    int         hwScore = 100;
    int         kernelScore = 100;
    int         envScore = 100;
    int         behaviorScore = 100;
    int         networkScore = 100;
    int         minCategoryScore = 100;
    double      trustVelocity = 0.0;
    std::string lowestCategory = "ALL";
    std::string dynamicTier = "TIER-1_TRUSTED";
};

class RealtimeTrustTracker {
public:
    void Init(const AggressivenessPolicy& policy, int initialTrust, int legacyDrivers, bool bootLeaks, bool cleanerLeak, bool hiveAnom, int subnetBans);
    RealtimeTrustSnapshot Step(const RealtimeBeatSignal& sig);
    RealtimeTrustSnapshot Current() const { return last_; }

private:
    AggressivenessPolicy  policy_{};
    double                hw_ = 100.0;
    double                krn_ = 100.0;
    double                env_ = 100.0;
    double                beh_ = 100.0;
    double                net_ = 100.0;
    double                hwCap_ = 100.0;
    double                krnCap_ = 100.0;
    double                envCap_ = 100.0;
    double                netCap_ = 100.0;
    RealtimeTrustSnapshot last_{};
};

} // namespace kry
