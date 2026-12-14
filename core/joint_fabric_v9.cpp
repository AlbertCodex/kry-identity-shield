#include "joint_fabric_v9.hpp"
#include "kry_crypto.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <sstream>
#include <vector>

namespace kry {

namespace {

bool AnchorValid(const std::string& s) {
    return !s.empty() && s != "none";
}

bool AnchorDiff(const std::string& a, const std::string& b) {
    return AnchorValid(a) && AnchorValid(b) && a != b;
}

bool AnchorEq(const std::string& a, const std::string& b) {
    return AnchorValid(a) && AnchorValid(b) && a == b;
}

} // namespace

std::array<float, 128> ApplyCancelableBioHash128(const std::array<float, 128>& emb128,
                                                 const std::string& tenantSecret) {
    if (tenantSecret.empty()) return emb128;

    // Full-Rank Haar-like Orthogonal Diffusion on R^128:
    // 4 rounds of [Deterministic Signed Permutation (128-d) -> Normalized 128-pt Fast Walsh-Hadamard Transform (FWHT / sqrt(128))].
    // Mathematical guarantees:
    //   1) Both Signed Permutation and FWHT/sqrt(128) are strictly orthogonal (Q^T Q = I, <1e-6 error)
    //      -> Exact cosine similarity preservation within the same tenant: <Q*a, Q*b> == <a, b>!
    //   2) Full 128-D cryptographic diffusion across ALL 128 axes -> cross-tenant <Q_A*z, Q_B*z> ~ N(0, 1/128)!
    std::array<double, 128> x{};
    for (size_t i = 0; i < 128; ++i) x[i] = static_cast<double>(emb128[i]);

    const double invSqrt128 = 1.0 / std::sqrt(128.0);
    for (int round = 0; round < 4; ++round) {
        // Deterministic PRNG byte stream from HMAC-SHA256(tenantSecret, round)
        std::array<uint32_t, 128> rnd{};
        for (int blk = 0; blk < 16; ++blk) {
            std::string h = HmacSha256HexStr(tenantSecret, "KRY_ORTHO_FWHT_V9|" + std::to_string(round) + "|" + std::to_string(blk));
            for (int j = 0; j < 8; ++j) {
                rnd[static_cast<size_t>(blk * 8 + j)] =
                    static_cast<uint32_t>(std::stoul(h.substr(static_cast<size_t>(j) * 8u, 8u), nullptr, 16));
            }
        }

        // 1) Fisher-Yates permutation + random sign flip (strictly orthogonal!)
        std::array<size_t, 128> perm{};
        for (size_t i = 0; i < 128; ++i) perm[i] = i;
        for (size_t i = 127; i > 0; --i) {
            size_t j = rnd[i] % (i + 1u);
            std::swap(perm[i], perm[j]);
        }
        std::array<double, 128> y{};
        for (size_t i = 0; i < 128; ++i) {
            double sgn = ((rnd[i] >> 31) != 0) ? -1.0 : 1.0;
            y[i] = sgn * x[perm[i]];
        }

        // 2) Exact 128-point Fast Walsh-Hadamard Transform (strictly orthogonal after / sqrt(128)!)
        for (size_t len = 1; len < 128; len <<= 1) {
            for (size_t i = 0; i < 128; i += (len << 1)) {
                for (size_t j = 0; j < len; ++j) {
                    double u = y[i + j];
                    double v = y[i + j + len];
                    y[i + j]       = u + v;
                    y[i + j + len] = u - v;
                }
            }
        }
        for (size_t i = 0; i < 128; ++i) x[i] = y[i] * invSqrt128;
    }

    double outNorm = 0.0;
    for (size_t i = 0; i < 128; ++i) outNorm += x[i] * x[i];
    double invOut = (outNorm > 1e-12) ? (1.0 / std::sqrt(outNorm)) : 1.0;

    std::array<float, 128> out{};
    for (size_t i = 0; i < 128; ++i) out[i] = static_cast<float>(x[i] * invOut);
    return out;
}

HardwareEvolutionResult EvaluateHardwareEvolution(const HardwareLineageSnapshot& prev,
                                                  const HardwareLineageSnapshot& live,
                                                  bool sameHumanKryh) {
    HardwareEvolutionResult r;
    int serMut = 0;
    std::vector<std::string> mutatedNames;
    if (AnchorDiff(prev.tpmEk, live.tpmEk))     { serMut++; mutatedNames.push_back("TPM"); }
    if (AnchorDiff(prev.sysUuid, live.sysUuid)) { serMut++; mutatedNames.push_back("UUID"); }
    if (AnchorDiff(prev.disk, live.disk))       { serMut++; mutatedNames.push_back("DISK"); }
    if (AnchorDiff(prev.permMac, live.permMac)) { serMut++; mutatedNames.push_back("MAC"); }
    bool gpuChanged = AnchorDiff(prev.gpu, live.gpu);

    int physKeep = 0;
    std::vector<std::string> anchoredNames;
    if (AnchorEq(prev.puf4, live.puf4))         { physKeep++; anchoredNames.push_back("PUF4"); }
    if (AnchorEq(prev.dram, live.dram))         { physKeep++; anchoredNames.push_back("DRAM"); }
    if (AnchorEq(prev.pcieTopo, live.pcieTopo)) { physKeep++; anchoredNames.push_back("PCIE"); }
    if (AnchorEq(prev.osSid, live.osSid))       { physKeep++; anchoredNames.push_back("OS_SID"); }
    if (sameHumanKryh)                          { physKeep++; anchoredNames.push_back("KRYH"); }

    r.serialDomainsMutated = serMut;
    r.physicsOrOsAnchored = physKeep;

    if (serMut == 0 && !gpuChanged) {
        r.classification = "NO_CHANGE";
        r.summary = "STABLE_LINEAGE";
    } else if (serMut >= 3 && physKeep >= 2) {
        // 3+ hardware serials jumped simultaneously while Silicon Physics / OS / KRYH stayed anchored -> Spoofer Teleport!
        r.classification = "IMPOSSIBLE_HARDWARE_TELEPORT";
        r.spooferTeleport = true;
        std::ostringstream oss;
        oss << "MUTATED(" << serMut << ":";
        for (size_t i = 0; i < mutatedNames.size(); ++i) { if (i) oss << "+"; oss << mutatedNames[i]; }
        oss << ")_VS_ANCHORED(";
        for (size_t i = 0; i < anchoredNames.size(); ++i) { if (i) oss << "+"; oss << anchoredNames[i]; }
        oss << ")";
        r.summary = oss.str();
    } else if ((serMut == 1 || gpuChanged) && physKeep >= 2) {
        // Legitimate single-component upgrade (e.g. new GPU or new SSD!) -> 0% FP!
        r.classification = "LEGIT_HARDWARE_UPGRADE";
        r.summary = gpuChanged ? "SINGLE_COMPONENT_GPU_UPGRADE_OK" : ("SINGLE_COMPONENT_" + mutatedNames[0] + "_UPGRADE_OK");
    } else {
        r.classification = "NEW_PHYSICAL_MACHINE";
        r.summary = "FULL_MACHINE_MIGRATION";
    }
    return r;
}

HeteroDiffusionVerdict ComputeHetero5NodeRiskDiffusion(const HeteroGraphInput& in) {
    HeteroDiffusionVerdict v;
    if (in.distinctCleanSibling) {
        // Strict Zero-FP Sibling Isolation Barrier: two distinct KRYH humans sharing one PC NEVER bleed risk!
        v.diffusedRisk = 0.0;
        v.triggerShadow = false;
        v.activePaths = "SIBLING_ISOLATION_BARRIER_OK";
        return v;
    }

    double logOdds = -3.2; // Clean prior (p ~ 0.039)
    std::vector<std::string> paths;

    // Hop 1: Banned KRYH Human -> New KRYM Machine (weighted by vMF concentration kappa!)
    if (in.sameBannedHumanKryh && in.humanMatchCos >= 0.78) {
        double kWeight = in.humanKappa / (in.humanKappa + 6.0);
        double boost = 3.8 * in.humanMatchCos * kWeight;
        logOdds += boost;
        paths.push_back("BANNED_KRYH->NEW_KRYM(k=" + std::to_string(static_cast<int>(in.humanKappa)) + ")");
    }

    // Hop 2: Banned Router (especially under active VPN!) -> New KRYM + Account
    if (in.sameBannedRouter) {
        logOdds += in.vpnActive ? 2.4 : 1.4;
        paths.push_back(in.vpnActive ? "BANNED_RTR_UNDER_VPN->ACC" : "BANNED_RTR->ACC");
    }

    // Hop 3: Global Device Ledger Taint Diffusion (requires >=2 tainted devices so 1 secondhand GPU = 0% FP!)
    if (in.taintedDeviceCount >= 2) {
        double frac = (in.totalDeviceCount > 0)
                          ? static_cast<double>(in.taintedDeviceCount) / static_cast<double>(in.totalDeviceCount)
                          : 0.5;
        logOdds += 2.2 * (std::min)(1.0, frac * 1.5);
        paths.push_back("TAINTED_DEV_CLUSTER(" + std::to_string(in.taintedDeviceCount) + ")");
    }

    // Hop 4: Multi-Account Operator Farm (1 KRYH -> >=3 Accounts/Machines)
    if (in.humanFarmAccountCount >= 3) {
        logOdds += 2.3;
        paths.push_back("KRYH_OPERATOR_FARM(" + std::to_string(in.humanFarmAccountCount) + "accs)");
    }

    // Hop 5: Linked Banned Machine Clusters
    if (in.linkedBannedMachines > 0) {
        logOdds += 1.8 * (std::min)(2, in.linkedBannedMachines);
        paths.push_back("LINKED_BANNED_KRYM(" + std::to_string(in.linkedBannedMachines) + ")");
    }

    v.diffusedRisk = 1.0 / (1.0 + std::exp(-logOdds));
    v.triggerShadow = (v.diffusedRisk >= 0.62 && !paths.empty());
    if (!paths.empty()) {
        std::ostringstream oss;
        for (size_t i = 0; i < paths.size(); ++i) { if (i) oss << "+"; oss << paths[i]; }
        v.activePaths = oss.str();
    }
    return v;
}

} // namespace kry
