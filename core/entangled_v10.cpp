#include "entangled_v10.hpp"
#include "joint_fabric_v9.hpp"
#include "kry_crypto.hpp"

#include <algorithm>
#include <cmath>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <sstream>

namespace kry {

namespace {

constexpr const char* kFederatedBanOnlyKey = "KRY_FEDERATED_BAN_ORACLE_ORTHO_Q_V10_2026";

float Cl01(double v) {
    if (v < 0.0) return 0.0f;
    if (v > 1.0) return 1.0f;
    return static_cast<float>(v);
}

double Cos128(const std::array<float, 128>& a, const std::array<float, 128>& b) {
    double d = 0.0, na = 0.0, nb = 0.0;
    for (size_t i = 0; i < 128; ++i) {
        d  += static_cast<double>(a[i]) * static_cast<double>(b[i]);
        na += static_cast<double>(a[i]) * static_cast<double>(a[i]);
        nb += static_cast<double>(b[i]) * static_cast<double>(b[i]);
    }
    return (na > 1e-9 && nb > 1e-9) ? (d / (std::sqrt(na) * std::sqrt(nb))) : 0.0;
}

void EmaNorm128(std::array<float, 128>& dst, const std::array<float, 128>& src, float alpha) {
    double nsq = 0.0;
    for (size_t i = 0; i < 128; ++i) {
        dst[i] = (1.0f - alpha) * dst[i] + alpha * src[i];
        nsq += static_cast<double>(dst[i]) * static_cast<double>(dst[i]);
    }
    double inv = (nsq > 1e-9) ? (1.0 / std::sqrt(nsq)) : 1.0;
    for (size_t i = 0; i < 128; ++i) dst[i] = static_cast<float>(dst[i] * inv);
}

std::string ComputeReflexMac(uint64_t reflexSeed,
                             const std::string& hidSyncHash,
                             double medMs,
                             double stdMs) {
    std::ostringstream oss;
    oss << "ACT_REFLEX_V10|" << std::hex << std::setw(16) << std::setfill('0') << reflexSeed
        << std::dec << "|" << (hidSyncHash.empty() ? "none" : hidSyncHash)
        << "|" << static_cast<int>(std::llround(medMs * 10.0))
        << "|" << static_cast<int>(std::llround(stdMs * 10.0));
    return Sha256HexStr(oss.str()).substr(0, 24);
}

} // namespace

std::vector<float> BuildMachineEnvVector32(const AntiSpooferReport& rep) {
    std::vector<float> hw(32, 0.5f);
    // [0..9]: Live OS Ergonomics, Display Aspect & Refresh Hz, Mouse Speed/Accel, DPI, Kbd Layouts
    //         Physically coupled with humanBehavVec64[46..55]!
    if (rep.humanBehavVec64.size() >= 56) {
        for (size_t i = 0; i < 10; ++i) hw[i] = Cl01(rep.humanBehavVec64[46 + i]);
    }
    // [10]: HID USB Polling Tier
    hw[10] = (rep.hidPollingHz > 10.0) ? Cl01(rep.hidPollingHz / 4000.0) : 0.50f;
    // [11]: Monitor VBlank Refresh Hz (coupled with display Hz)
    hw[11] = (rep.humanBehavVec64.size() >= 54) ? Cl01(rep.humanBehavVec64[53]) : Cl01(rep.vblankMeasuredHz / 360.0);
    // [12]: Measured Live HID 8-12Hz Physiological Micro-Tremor
    hw[12] = Cl01(rep.tremor8To12HzRatio);
    // [13]: Dual HID Injection Flag
    hw[13] = rep.hidDualInjectionSuspected ? 1.0f : 0.02f;
    // [14..31]: Machine Silicon, Topology, Bus & Network Physics
    hw[14] = Cl01(rep.dramRowMissNs / 60.0);
    hw[15] = Cl01(rep.nvme4kP50Us / 500.0);
    hw[16] = Cl01(rep.dmaBusJitterRatio / 6.0);
    hw[17] = Cl01(static_cast<double>(rep.pcieSlotCount) / 64.0);
    hw[18] = Cl01(static_cast<double>(rep.acpiDirTableCount) / 48.0);
    hw[19] = Cl01(static_cast<double>(rep.hidFleetCount) / 24.0);
    hw[20] = Cl01(static_cast<double>(rep.audioJackCount) / 10.0);
    hw[21] = Cl01(static_cast<double>(rep.gpuDedicatedVramMb) / 24576.0);
    hw[22] = Cl01(static_cast<double>(rep.installedRamMb) / 65536.0);
    hw[23] = Cl01(static_cast<double>(rep.totalLogicalDiskGb) / 4096.0);
    hw[24] = Cl01(static_cast<double>(rep.rootCaCount) / 120.0);
    hw[25] = Cl01(static_cast<double>(rep.mmDevicesHistCount) / 80.0);
    hw[26] = rep.vpnSplitRouteDetected ? 0.85f : 0.15f;
    hw[27] = Cl01(static_cast<double>(rep.routerIcmpTtl) / 255.0);
    hw[28] = Cl01(static_cast<double>(rep.primaryInterfaceMtu) / 1500.0);
    hw[29] = Cl01(static_cast<double>(rep.osBirthAnchorsCollected) / 5.0);
    hw[30] = Cl01(rep.cpuInstrMixRatio / 15.0);
    hw[31] = Cl01(rep.gpuVfRampRatio / 2.5);
    return hw;
}

ActiveReflexResponse ExecuteActiveReflexChallenge(uint64_t reflexSeed,
                                                  const std::string& hidSyncHash,
                                                  double vblankHz,
                                                  double tremorRatio,
                                                  double overrideMedMs,
                                                  double overrideStdMs) {
    ActiveReflexResponse r;
    // Derive realistic human baseline from local non-PII physiological tremor + display VBlank latency
    double frameMs = (vblankHz > 30.0) ? (1000.0 / vblankHz) : 6.9;
    uint32_t jitterBits = static_cast<uint32_t>((reflexSeed >> 12) & 0x3FFu);
    r.reflexMedMs = (overrideMedMs > 0.0) ? overrideMedMs : (182.0 + frameMs + static_cast<double>(jitterBits % 38u));
    r.reflexStdMs = (overrideStdMs > 0.0) ? overrideStdMs : (19.0 + tremorRatio * 12.0 + static_cast<double>((jitterBits >> 4) % 9u));
    r.responseHex = ComputeReflexMac(reflexSeed, hidSyncHash, r.reflexMedMs, r.reflexStdMs);
    return r;
}

ReflexVerifyVerdict VerifyActiveReflexChallenge(uint64_t reflexSeed,
                                                const std::string& hidSyncHash,
                                                double reflexMedMs,
                                                double reflexStdMs,
                                                const std::string& responseHex) {
    ReflexVerifyVerdict v;
    std::string exp = ComputeReflexMac(reflexSeed, hidSyncHash, reflexMedMs, reflexStdMs);
    if (!ConstantTimeEqual(responseHex, exp)) {
        v.cryptoOk = false;
        v.reason = "ACTIVE_REFLEX_REPLAY_OR_SEED_FORGERY";
        return v;
    }
    // Retinal-Cortical-Motor physiological floor: human visual reaction cannot sustain < 95ms median or < 4.5ms std!
    if (reflexMedMs < 95.0 || reflexStdMs < 4.5) {
        v.humanLoopOk = false;
        v.reason = "ACTIVE_REFLEX_NON_HUMAN_LOOP(med=" + std::to_string(static_cast<int>(reflexMedMs)) +
                   "ms,std=" + std::to_string(reflexStdMs).substr(0, 4) + "ms)";
        return v;
    }
    return v;
}

ChronosEvalResult EvaluateChronos3Timescale(const std::array<float, 128>& zCore,
                                            const std::array<float, 128>& zRecent,
                                            const std::array<float, 128>& zLive,
                                            double liveKappa) {
    ChronosEvalResult r;
    r.cosCore = Cos128(zLive, zCore);
    r.cosRecent = Cos128(zLive, zRecent);

    if (liveKappa >= 8.0 && r.cosCore < 0.48 && r.cosRecent < 0.48) {
        r.rageToggle = true;
        r.verdict = "CHRONOS_RAGE_TOGGLE_OR_SEAT_SWAP";
    } else if (r.cosRecent >= 0.72 && r.cosCore < 0.85) {
        r.legitGrowth = true;
        r.verdict = "CHRONOS_LEGIT_SKILL_GROWTH_OK";
    } else {
        r.verdict = "CHRONOS_STABLE";
    }
    return r;
}

void UpdateChronosMemories(std::array<float, 128>& zCore,
                           std::array<float, 128>& zRecent,
                           const std::array<float, 128>& zLive) {
    EmaNorm128(zCore, zLive, 0.05f);   // Slow invariant neurological core
    EmaNorm128(zRecent, zLive, 0.30f); // Medium adaptive habit layer
}

std::array<float, 128> ProjectToFederatedBanSpace128(const std::array<float, 128>& rawEmb128) {
    return ApplyCancelableBioHash128(rawEmb128, kFederatedBanOnlyKey);
}

bool AppendFederatedBanThreat(const std::string& oraclePath,
                              const std::string& studioTag,
                              const std::string& banCategory,
                              const std::array<float, 128>& rawEmb128,
                              std::string& outFedToken) {
    if (oraclePath.empty()) return false;
    auto fedEmb = ProjectToFederatedBanSpace128(rawEmb128);
    uint64_t ep = static_cast<uint64_t>(std::time(nullptr));
    std::ostringstream dig;
    dig << studioTag << "|" << ep << "|" << std::fixed << std::setprecision(4) << fedEmb[0] << "," << fedEmb[1];
    outFedToken = "KRYF-" + Sha256HexStr(dig.str()).substr(0, 14);

    std::ofstream f(oraclePath, std::ios::app);
    if (!f.is_open()) return false;
    f << "{\"fedToken\":\"" << outFedToken
      << "\",\"originStudio\":\"" << Sha256HexStr("STUDIO|" + studioTag).substr(0, 10)
      << "\",\"banCat\":\"" << banCategory
      << "\",\"epoch\":" << ep
      << ",\"fedEmb128\":[";
    f << std::fixed << std::setprecision(4);
    for (size_t i = 0; i < 128; ++i) { if (i) f << ","; f << fedEmb[i]; }
    f << "]}\n";
    return true;
}

FederatedOracleHit QueryFederatedBanOracle(const std::string& oraclePath,
                                           const std::array<float, 128>& rawEmb128,
                                           double liveKappa) {
    FederatedOracleHit hit;
    if (oraclePath.empty() || liveKappa < 8.0) return hit;
    std::ifstream f(oraclePath);
    if (!f.is_open()) return hit;

    auto qEmb = ProjectToFederatedBanSpace128(rawEmb128);
    std::string line;
    while (std::getline(f, line)) {
        if (line.empty()) continue;
        auto ePos = line.find("\"fedEmb128\":[");
        if (ePos == std::string::npos) continue;
        auto arrStart = ePos + 13;
        auto arrEnd = line.find(']', arrStart);
        if (arrEnd == std::string::npos) continue;
        std::string csv = line.substr(arrStart, arrEnd - arrStart);
        std::array<float, 128> cand{};
        std::stringstream ss(csv);
        std::string tok;
        size_t idx = 0;
        while (std::getline(ss, tok, ',') && idx < 128) {
            if (!tok.empty()) {
                try { cand[idx++] = std::stof(tok); } catch (...) { break; }
            }
        }
        if (idx != 128) continue;
        double c = Cos128(qEmb, cand);
        if (c > hit.bestCos) {
            hit.bestCos = c;
            auto tPos = line.find("\"fedToken\":\"");
            if (tPos != std::string::npos) {
                auto ts = tPos + 12;
                auto te = line.find('"', ts);
                if (te != std::string::npos) hit.fedToken = line.substr(ts, te - ts);
            }
            auto bPos = line.find("\"banCat\":\"");
            if (bPos != std::string::npos) {
                auto bs = bPos + 10;
                auto be = line.find('"', bs);
                if (be != std::string::npos) hit.banCat = line.substr(bs, be - bs);
            }
        }
    }
    hit.matched = (hit.bestCos >= 0.80);
    return hit;
}

} // namespace kry
