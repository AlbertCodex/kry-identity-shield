#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include "kry_protocol.hpp"

namespace kry {

struct ActiveSiliconChallengeResult {
    uint64_t    seedUsed       = 0;
    uint32_t    corePairMask   = 0;
    uint32_t    dramStride     = 0;
    double      measuredNs     = 0.0;
    std::string responseHex; // Deterministic nonce-bound proof of real physical execution
};

// Pillar 5 + 6: Pure Ring-3 Deep Silicon Physics v2 (DRAM Row-Buffer, NVMe 4K Curve, GPU Ramp)
// + Ring-3 Memory Forensics (Module-Stomping disk-vs-RAM .text check, Sleep-Obfuscation scan)
// + Behavioral Motor Biometrics 24-d extraction (privacy-safe stats + motorStability damping).
void CollectForensicsV5Telemetry(AntiSpooferReport& rep);

// Pillar 3: Nonce-parameterized Active Physical Silicon Challenge-Response
// Defeats cached/replayed hardware profiles & synthetic emulators!
ActiveSiliconChallengeResult ExecuteActiveSiliconChallenge(uint64_t physSeed,
                                                           const std::string& dramHash,
                                                           const std::string& nvmeHash);

// Pillar 7: Hardware TPM 2.0 Quote over PCR0|PCR1|PCR2|PCR7|nonce (ECDSA P-256 via PCP)
bool BuildTpm2PcrQuote(const std::string& nonceHex,
                       const std::string& pcr02Hash,
                       const std::string& pcr1Hash,
                       const std::string& pcr7Hash,
                       std::string& outPcrDigest,
                       std::string& outPubHex,
                       std::string& outSigHex);

// Pillar 2: Builds the 32-d Spoofer DNA artifact vector for live Spoofer Attribution ML
std::vector<float> BuildSpooferDnaVector32(const AntiSpooferReport& rep,
                                           int legacyDrvCount,
                                           bool ntSplit,
                                           bool hiveAnom);

} // namespace kry
