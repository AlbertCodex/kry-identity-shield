#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace kry {

struct RawTbsPcrSnapshot {
    bool        tbsAvailable   = false;
    bool        pcrReadOk      = false;
    uint32_t    tpmManufacturerId = 0;
    std::string pcr0Hex;
    std::string pcr1Hex;
    std::string pcr2Hex;
    std::string pcr7Hex;
    std::string combinedPcrDigestHex; // SHA-256 over raw hardware PCR0|1|2|7 directly from TPM silicon via TBS
};

struct BinaryTpmsAttestQuote {
    bool        ok = false;
    bool        hardwareTbsBacked = false;
    std::string tpmsAttestHex; // Binary TPMS_ATTEST blob: Magic(FF544347) | Type(8018) | ExtraData(nonce) | PCRDigest
    std::string pubKeyHex;     // TPM 2.0 ECDSA P-256 public key blob
    std::string sigHex;        // TPM 2.0 ECDSA P-256 signature over raw TPMS_ATTEST bytes
    std::string pcrDigestHex;
};

// Direct Windows TPM Base Services (Tbsip_Submit_Command) TPM_CC_PCR_Read (0x0000017E)
// Reads live SHA-256 PCR[0,1,2,7] directly from hardware TPM silicon, bypassing WinAPI/TCG-log hooks!
RawTbsPcrSnapshot ReadRawTbsHardwarePcrs();

// Builds binary TPMS_ATTEST (0xFF544347 / 0x8018) binding server nonce + raw hardware PCR[0,1,2,7] digest
// and signs the raw binary TPMS_ATTEST bytes using Hardware TPM 2.0 ECDSA P-256 (MS_PLATFORM_CRYPTO_PROVIDER).
BinaryTpmsAttestQuote BuildBinaryTpmsAttestQuote(const std::string& serverNonceHex,
                                                 const std::string& fallbackPcr02,
                                                 const std::string& fallbackPcr1,
                                                 const std::string& fallbackPcr7);

// Server-side parser + cryptographic verifier for Binary TPMS_ATTEST Quote
bool VerifyBinaryTpmsAttestQuote(const std::string& tpmsAttestHex,
                                 const std::string& expectedNonceHex,
                                 const std::string& pubKeyHex,
                                 const std::string& sigHex,
                                 std::string& outPcrDigestHex);

} // namespace kry
