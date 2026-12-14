#pragma once
#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace kry {

// =========================================================================
// Anti-Spoofing 9.0 "Joint Identity Fabric" - Modular & Universal Primitives
// =========================================================================

// 1) Cancelable Orthogonal BioHash (Q_tenant on R^128 via 16 Householder Reflections)
//    - Exact orthogonality: <Q*a, Q*b> == <a, b> (< 1e-6 error)
//    - Cross-tenant unlinkability: <Q_GameA*z, Q_GameB*z> ~ 0.00
//    - Instant cryptographic revocation by rotating tenantSecret!
std::array<float, 128> ApplyCancelableBioHash128(const std::array<float, 128>& emb128,
                                                 const std::string& tenantSecret);

// 2) KRYM Hardware Evolution / Lineage Classifier
struct HardwareLineageSnapshot {
    std::string tpmEk;
    std::string sysUuid;
    std::string disk;
    std::string permMac;
    std::string gpu;
    std::string pcieTopo;
    std::string puf4;
    std::string dram;
    std::string osSid;
};

struct HardwareEvolutionResult {
    std::string classification = "NO_CHANGE"; // NO_CHANGE | LEGIT_HARDWARE_UPGRADE | NEW_PHYSICAL_MACHINE | IMPOSSIBLE_HARDWARE_TELEPORT
    int serialDomainsMutated = 0;
    int physicsOrOsAnchored  = 0;
    bool spooferTeleport     = false;
    std::string summary      = "NONE";
};

HardwareEvolutionResult EvaluateHardwareEvolution(const HardwareLineageSnapshot& prev,
                                                  const HardwareLineageSnapshot& live,
                                                  bool sameHumanKryh);

// 3) 5-Node Heterogeneous Bipartite Risk Diffusion (Account <-> KRYM <-> KRYH <-> Router <-> Device)
//    Strict Zero-FP Sibling Isolation: risk NEVER crosses from KRYH_A to a distinct KRYH_B on the same KRYM!
struct HeteroGraphInput {
    bool   sameBannedHumanKryh   = false;
    double humanMatchCos         = 0.0;
    double humanKappa            = 0.0;
    bool   sameBannedRouter      = false;
    bool   vpnActive             = false;
    int    taintedDeviceCount    = 0;
    int    totalDeviceCount      = 0;
    int    linkedBannedMachines  = 0;
    int    humanFarmAccountCount = 1;
    bool   distinctCleanSibling  = false; // Same KRYM as a clean/other human, but DIFFERENT KRYH -> Zero-FP barrier!
};

struct HeteroDiffusionVerdict {
    double diffusedRisk    = 0.0;  // 0..1 Bayesian risk score across all 5 node types
    bool   triggerShadow   = false;
    std::string activePaths = "NONE";
};

HeteroDiffusionVerdict ComputeHetero5NodeRiskDiffusion(const HeteroGraphInput& in);

} // namespace kry
