#pragma once
#include "../include/kry_protocol.hpp"
#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace kry {

// =========================================================================
// Anti-Spoofing 10.0 "Entangled Identity Physics" — Modular Core
// =========================================================================

// 1) Builds 32-d Machine & Physical Environment Vector for KryEntangledNet (CLIP Cross-Attn)
std::vector<float> BuildMachineEnvVector32(const AntiSpooferReport& rep);

// 2) Active Micro-Reflex Challenge-Response (Silicon-to-Retina-to-Wrist-to-HID Closed Loop)
struct ActiveReflexResponse {
    double      reflexMedMs = 198.0; // Retinal-cortical-motor latency median (humans: ~155-290ms)
    double      reflexStdMs = 24.5;  // Natural log-normal human variance (bots/triggerbots: < 4ms)
    std::string responseHex;         // 24-hex cryptographic binding to server reflexSeed
};

ActiveReflexResponse ExecuteActiveReflexChallenge(uint64_t reflexSeed,
                                                  const std::string& hidSyncHash,
                                                  double vblankHz,
                                                  double tremorRatio,
                                                  double overrideMedMs = 0.0,
                                                  double overrideStdMs = 0.0);

struct ReflexVerifyVerdict {
    bool        cryptoOk       = true;
    bool        humanLoopOk    = true;
    std::string reason         = "VERIFIED_HUMAN_REFLEX_LOOP";
};

ReflexVerifyVerdict VerifyActiveReflexChallenge(uint64_t reflexSeed,
                                                const std::string& hidSyncHash,
                                                double reflexMedMs,
                                                double reflexStdMs,
                                                const std::string& responseHex);

// 3) 3-Timescale Human Memory Bank (KRYH-Chronos: z_core alpha=0.05 + z_recent alpha=0.30 + z_live)
struct ChronosEvalResult {
    double      cosCore     = 1.0;
    double      cosRecent   = 1.0;
    bool        rageToggle  = false; // Sudden intra-session step-jump away from BOTH core & recent!
    bool        legitGrowth = false; // Smooth gradual evolution over sessions -> 0% FP!
    std::string verdict     = "CHRONOS_STABLE";
};

ChronosEvalResult EvaluateChronos3Timescale(const std::array<float, 128>& zCore,
                                            const std::array<float, 128>& zRecent,
                                            const std::array<float, 128>& zLive,
                                            double liveKappa);

void UpdateChronosMemories(std::array<float, 128>& zCore,
                           std::array<float, 128>& zRecent,
                           const std::array<float, 128>& zLive);

// 4) Blinded Federated Cross-Studio Threat Bridge (Confirmed Bans ONLY — Zero Tracking of Clean Users!)
struct FederatedThreatEntry {
    std::string fedToken;            // "KRYF-..."
    std::string originStudioTag;     // Pseudonymous studio hash (zero PII!)
    std::string banCategory;
    std::array<float, 128> fedEmb{}; // Projected into dedicated Q_federated_ban_only orthogonal space!
    bool        hasEmb = false;
    uint64_t    epoch  = 0;
};

// Projects raw 128-d embedding into the dedicated ban-only federated space (unlinkable to any studio's Q_tenant!)
std::array<float, 128> ProjectToFederatedBanSpace128(const std::array<float, 128>& rawEmb128);

bool AppendFederatedBanThreat(const std::string& oraclePath,
                              const std::string& studioTag,
                              const std::string& banCategory,
                              const std::array<float, 128>& rawEmb128,
                              std::string& outFedToken);

struct FederatedOracleHit {
    bool        matched   = false;
    double      bestCos   = 0.0;
    std::string fedToken  = "none";
    std::string banCat    = "none";
};

FederatedOracleHit QueryFederatedBanOracle(const std::string& oraclePath,
                                           const std::array<float, 128>& rawEmb128,
                                           double liveKappa);

} // namespace kry
