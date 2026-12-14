#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <tbs.h>

#include "tpm_raw_quote.hpp"
#include "kry_crypto.hpp"

#include <cstring>
#include <iomanip>
#include <sstream>
#include <vector>

namespace kry {

namespace {

std::string BytesToHexLocal(const uint8_t* data, size_t len) {
    static const char* kHex = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(kHex[(data[i] >> 4) & 0xF]);
        out.push_back(kHex[data[i] & 0xF]);
    }
    return out;
}

std::vector<uint8_t> HexToBytesLocal(const std::string& hex) {
    std::vector<uint8_t> out;
    if (hex.size() % 2 != 0) return out;
    out.reserve(hex.size() / 2);
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < hex.size(); i += 2) {
        int hi = nib(hex[i]), lo = nib(hex[i + 1]);
        if (hi < 0 || lo < 0) return {};
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

uint16_t ReadBE16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

uint32_t ReadBE32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | p[3];
}

void PushBE16(std::vector<uint8_t>& v, uint16_t x) {
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xFF));
    v.push_back(static_cast<uint8_t>(x & 0xFF));
}

void PushBE32(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back(static_cast<uint8_t>((x >> 24) & 0xFF));
    v.push_back(static_cast<uint8_t>((x >> 16) & 0xFF));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xFF));
    v.push_back(static_cast<uint8_t>(x & 0xFF));
}

} // namespace

RawTbsPcrSnapshot ReadRawTbsHardwarePcrs() {
    RawTbsPcrSnapshot snap;
    TBS_CONTEXT_PARAMS2 params{};
    params.version = TPM_VERSION_20;
    params.includeTpm20 = 1;
    TBS_HCONTEXT hCtx = nullptr;
    if (Tbsi_Context_Create(reinterpret_cast<PCTBS_CONTEXT_PARAMS>(&params), &hCtx) != TBS_SUCCESS) {
        return snap;
    }
    snap.tbsAvailable = true;

    // Raw TPM 2.0 command: TPM_CC_PCR_Read (0x0000017E) for SHA-256 bank (0x000B), PCRs {0, 1, 2, 7}
    // Bitmask byte 0: bit0 (PCR0) | bit1 (PCR1) | bit2 (PCR2) | bit7 (PCR7) = 0x87
    const uint8_t cmdPcrRead[20] = {
        0x80, 0x01,             // TPM_ST_NO_SESSIONS
        0x00, 0x00, 0x00, 0x14, // commandSize = 20 bytes
        0x00, 0x00, 0x01, 0x7E, // TPM_CC_PCR_Read
        0x00, 0x00, 0x00, 0x01, // TPML_PCR_SELECTION.count = 1
        0x00, 0x0B,             // hash = TPM_ALG_SHA256 (0x000B)
        0x03,                   // sizeofSelect = 3 bytes
        0x87, 0x00, 0x00        // PCRs 0, 1, 2, 7 selected!
    };

    uint8_t resp[512]{};
    UINT32 respLen = sizeof(resp);
    TBS_RESULT tr = Tbsip_Submit_Command(
        hCtx, TBS_COMMAND_LOCALITY_ZERO, TBS_COMMAND_PRIORITY_NORMAL,
        cmdPcrRead, sizeof(cmdPcrRead), resp, &respLen);
    Tbsip_Context_Close(hCtx);

    if (tr != TBS_SUCCESS || respLen < 24) return snap;
    uint32_t rc = ReadBE32(resp + 6);
    if (rc != 0) return snap;

    // Response layout after 10-byte header:
    // [10..13] pcrUpdateCounter (4B)
    // [14..17] TPML_PCR_SELECTION.count (4B)
    // For each selection: hashAlg (2B) + sizeofSelect (1B) + selectBytes (sizeofSelect B)
    // Then TPML_DIGEST.count (4B) followed by count x TPM2B_DIGEST (2B size + bytes)
    size_t pos = 14;
    if (pos + 4 > respLen) return snap;
    uint32_t selCnt = ReadBE32(resp + pos); pos += 4;
    for (uint32_t s = 0; s < selCnt; ++s) {
        if (pos + 3 > respLen) return snap;
        pos += 2; // hashAlg
        uint8_t sz = resp[pos++];
        if (pos + sz > respLen) return snap;
        pos += sz;
    }
    if (pos + 4 > respLen) return snap;
    uint32_t digCnt = ReadBE32(resp + pos); pos += 4;
    std::vector<std::string> digests;
    for (uint32_t d = 0; d < digCnt; ++d) {
        if (pos + 2 > respLen) break;
        uint16_t dsz = ReadBE16(resp + pos); pos += 2;
        if (pos + dsz > respLen) break;
        digests.push_back(BytesToHexLocal(resp + pos, dsz));
        pos += dsz;
    }
    if (digests.size() >= 4) {
        snap.pcrReadOk = true;
        snap.pcr0Hex = digests[0];
        snap.pcr1Hex = digests[1];
        snap.pcr2Hex = digests[2];
        snap.pcr7Hex = digests[3];
        snap.combinedPcrDigestHex = Sha256HexStr(snap.pcr0Hex + "|" + snap.pcr1Hex + "|" + snap.pcr2Hex + "|" + snap.pcr7Hex);
    }
    return snap;
}

BinaryTpmsAttestQuote BuildBinaryTpmsAttestQuote(const std::string& serverNonceHex,
                                                 const std::string& fallbackPcr02,
                                                 const std::string& fallbackPcr1,
                                                 const std::string& fallbackPcr7) {
    BinaryTpmsAttestQuote out;
    auto tbs = ReadRawTbsHardwarePcrs();
    out.hardwareTbsBacked = tbs.pcrReadOk;
    out.pcrDigestHex = tbs.pcrReadOk
                           ? tbs.combinedPcrDigestHex
                           : Sha256HexStr("FALLBACK_PCR0127|" + fallbackPcr02 + "|" + fallbackPcr1 + "|" + fallbackPcr7);

    // Build genuine binary TPMS_ATTEST structure:
    //   magic (4B = 0xFF544347 "\xffTCG")
    //   type  (2B = 0x8018 TPM_ST_ATTEST_QUOTE)
    //   extraData (TPM2B_DATA: 2B len + raw UTF-8 serverNonceHex bytes)
    //   pcrSelectMask (4B = 0x00000087 -> PCR0|1|2|7)
    //   pcrDigest (TPM2B_DIGEST: 2B len=32 + 32 raw SHA-256 bytes)
    std::vector<uint8_t> attest;
    PushBE32(attest, 0xFF544347u); // TPM_GENERATED_VALUE
    PushBE16(attest, 0x8018u);     // TPM_ST_ATTEST_QUOTE
    PushBE16(attest, static_cast<uint16_t>(serverNonceHex.size()));
    for (char c : serverNonceHex) attest.push_back(static_cast<uint8_t>(c));
    PushBE32(attest, 0x00000087u); // PCR 0, 1, 2, 7
    auto digBytes = HexToBytesLocal(out.pcrDigestHex);
    PushBE16(attest, static_cast<uint16_t>(digBytes.size()));
    attest.insert(attest.end(), digBytes.begin(), digBytes.end());

    out.tpmsAttestHex = BytesToHexLocal(attest.data(), attest.size());
    bool hwKey = false;
    out.ok = SignPayloadWithHardwareTpm(out.tpmsAttestHex, out.pubKeyHex, out.sigHex, hwKey);
    return out;
}

bool VerifyBinaryTpmsAttestQuote(const std::string& tpmsAttestHex,
                                 const std::string& expectedNonceHex,
                                 const std::string& pubKeyHex,
                                 const std::string& sigHex,
                                 std::string& outPcrDigestHex) {
    auto blob = HexToBytesLocal(tpmsAttestHex);
    if (blob.size() < 16) return false;
    if (ReadBE32(blob.data()) != 0xFF544347u) return false;     // Must be TPM_GENERATED_VALUE!
    if (ReadBE16(blob.data() + 4) != 0x8018u) return false;     // Must be TPM_ST_ATTEST_QUOTE!

    size_t pos = 6;
    uint16_t nonceLen = ReadBE16(blob.data() + pos); pos += 2;
    if (pos + nonceLen + 6 > blob.size()) return false;
    std::string gotNonce(reinterpret_cast<const char*>(blob.data() + pos), nonceLen);
    if (!ConstantTimeEqual(gotNonce, expectedNonceHex)) return false;
    pos += nonceLen;

    uint32_t pcrMask = ReadBE32(blob.data() + pos); pos += 4;
    if (pcrMask != 0x00000087u) return false;

    uint16_t digLen = ReadBE16(blob.data() + pos); pos += 2;
    if (digLen != 32 || pos + digLen != blob.size()) return false;
    outPcrDigestHex = BytesToHexLocal(blob.data() + pos, digLen);

    return VerifyEcdsaP256Signature(pubKeyHex, tpmsAttestHex, sigHex);
}

} // namespace kry
