#pragma once
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <bcrypt.h>
#include <ncrypt.h>

#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

namespace kry {

inline std::string RawBytesToHex(const BYTE* data, size_t len) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (size_t i = 0; i < len; ++i) oss << std::setw(2) << static_cast<unsigned int>(data[i]);
    return oss.str();
}

inline std::vector<BYTE> HexStrToBytes(const std::string& hex) {
    std::vector<BYTE> out;
    if (hex.size() % 2 != 0) return out;
    out.reserve(hex.size() / 2);
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        return -1;
    };
    for (size_t i = 0; i < hex.size(); i += 2) {
        int hi = nib(hex[i]), lo = nib(hex[i + 1]);
        if (hi < 0 || lo < 0) return {};
        out.push_back(static_cast<BYTE>((hi << 4) | lo));
    }
    return out;
}

inline std::vector<BYTE> Sha256RawBytes(const std::string& data) {
    std::vector<BYTE> digest;
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0))) return digest;
    DWORD objSz = 0, dummy = 0;
    BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objSz), sizeof(DWORD), &dummy, 0);
    std::vector<BYTE> obj(objSz);
    if (BCRYPT_SUCCESS(BCryptCreateHash(hAlg, &hHash, obj.data(), objSz, nullptr, 0, 0))) {
        BCryptHashData(hHash, reinterpret_cast<PUCHAR>(const_cast<char*>(data.data())), static_cast<ULONG>(data.size()), 0);
        digest.resize(32);
        if (!BCRYPT_SUCCESS(BCryptFinishHash(hHash, digest.data(), 32, 0))) digest.clear();
        BCryptDestroyHash(hHash);
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return digest;
}

inline std::string Sha256HexStr(const std::string& data) {
    auto d = Sha256RawBytes(data);
    return d.empty() ? std::string() : RawBytesToHex(d.data(), d.size());
}

inline std::string HmacSha256HexStr(const std::string& key, const std::string& msg) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG))) return {};
    DWORD objSz = 0, dummy = 0;
    BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objSz), sizeof(DWORD), &dummy, 0);
    std::vector<BYTE> obj(objSz);
    if (!BCRYPT_SUCCESS(BCryptCreateHash(hAlg, &hHash, obj.data(), objSz,
                                         reinterpret_cast<PUCHAR>(const_cast<char*>(key.data())),
                                         static_cast<ULONG>(key.size()), 0))) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return {};
    }
    BCryptHashData(hHash, reinterpret_cast<PUCHAR>(const_cast<char*>(msg.data())), static_cast<ULONG>(msg.size()), 0);
    BYTE digest[32]{};
    BCryptFinishHash(hHash, digest, 32, 0);
    BCryptDestroyHash(hHash);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return RawBytesToHex(digest, 32);
}

inline bool ConstantTimeEqual(const std::string& a, const std::string& b) {
    if (a.size() != b.size() || a.empty()) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); ++i) diff |= static_cast<unsigned char>(a[i] ^ b[i]);
    return diff == 0;
}

inline std::string PrivacyHashAnchor(const std::string& deploymentSalt, const std::string& tag, const std::string& rawVal) {
    if (rawVal.empty() || rawVal == "none") return "none";
    return HmacSha256HexStr(deploymentSalt, tag + ":" + rawVal).substr(0, 24);
}

// Ephemeral ECDH P-256 session agreement (replaces static PSK wire secret)
struct EcdhP256Session {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_KEY_HANDLE hKey = nullptr;
    std::string pubBlobHex;

    ~EcdhP256Session() {
        if (hKey) BCryptDestroyKey(hKey);
        if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
    }

    bool Generate() {
        if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_ECDH_P256_ALGORITHM, nullptr, 0))) return false;
        if (!BCRYPT_SUCCESS(BCryptGenerateKeyPair(hAlg, &hKey, 256, 0))) return false;
        if (!BCRYPT_SUCCESS(BCryptFinalizeKeyPair(hKey, 0))) return false;
        DWORD cbPub = 0;
        if (!BCRYPT_SUCCESS(BCryptExportKey(hKey, nullptr, BCRYPT_ECCPUBLIC_BLOB, nullptr, 0, &cbPub, 0))) return false;
        std::vector<BYTE> pub(cbPub);
        if (!BCRYPT_SUCCESS(BCryptExportKey(hKey, nullptr, BCRYPT_ECCPUBLIC_BLOB, pub.data(), cbPub, &cbPub, 0))) return false;
        pubBlobHex = RawBytesToHex(pub.data(), cbPub);
        return true;
    }

    std::string DeriveMacKeyHex(const std::string& peerPubHex) const {
        if (!hAlg || !hKey) return {};
        auto peerBytes = HexStrToBytes(peerPubHex);
        if (peerBytes.empty()) return {};
        BCRYPT_KEY_HANDLE hPeer = nullptr;
        if (!BCRYPT_SUCCESS(BCryptImportKeyPair(hAlg, nullptr, BCRYPT_ECCPUBLIC_BLOB, &hPeer,
                                                peerBytes.data(), static_cast<ULONG>(peerBytes.size()), 0))) {
            return {};
        }
        BCRYPT_SECRET_HANDLE hSec = nullptr;
        std::string out;
        if (BCRYPT_SUCCESS(BCryptSecretAgreement(hKey, hPeer, &hSec, 0))) {
            BCryptBuffer kdfParam{};
            kdfParam.BufferType = KDF_HASH_ALGORITHM;
            kdfParam.pvBuffer = const_cast<wchar_t*>(BCRYPT_SHA256_ALGORITHM);
            kdfParam.cbBuffer = static_cast<ULONG>((wcslen(BCRYPT_SHA256_ALGORITHM) + 1) * sizeof(wchar_t));
            BCryptBufferDesc desc{ BCRYPTBUFFER_VERSION, 1, &kdfParam };

            BYTE derived[32]{};
            ULONG resLen = 0;
            if (BCRYPT_SUCCESS(BCryptDeriveKey(hSec, BCRYPT_KDF_HASH, &desc, derived, 32, &resLen, 0)) && resLen == 32) {
                out = RawBytesToHex(derived, 32);
            }
            BCryptDestroySecret(hSec);
        }
        BCryptDestroyKey(hPeer);
        return out;
    }
};

// Hardware TPM 2.0 ECDSA P-256 Attestation Signing via MS_PLATFORM_CRYPTO_PROVIDER
inline bool SignPayloadWithHardwareTpm(const std::string& challengeData,
                                       std::string& outPubBlobHex,
                                       std::string& outSigHex,
                                       bool& outHardwareBacked) {
    outPubBlobHex.clear();
    outSigHex.clear();
    outHardwareBacked = false;

    auto digest = Sha256RawBytes(challengeData);
    if (digest.size() != 32) return false;

    NCRYPT_PROV_HANDLE hProv = 0;
    if (NCryptOpenStorageProvider(&hProv, MS_PLATFORM_CRYPTO_PROVIDER, 0) != ERROR_SUCCESS || !hProv) {
        return false;
    }

    NCRYPT_KEY_HANDLE hKey = 0;
    SECURITY_STATUS st = NCryptOpenKey(hProv, &hKey, L"KRY_V10_TPM_ATTEST_P256", 0, 0);
    if (st != ERROR_SUCCESS) {
        st = NCryptCreatePersistedKey(hProv, &hKey, BCRYPT_ECDSA_P256_ALGORITHM, L"KRY_V10_TPM_ATTEST_P256", 0, 0);
        if (st == ERROR_SUCCESS) {
            st = NCryptFinalizeKey(hKey, 0);
        }
    }

    if (st == ERROR_SUCCESS && hKey) {
        DWORD implType = 0, cbImpl = sizeof(implType);
        if (NCryptGetProperty(hProv, NCRYPT_IMPL_TYPE_PROPERTY, reinterpret_cast<PBYTE>(&implType), sizeof(implType), &cbImpl, 0) == ERROR_SUCCESS) {
            outHardwareBacked = ((implType & NCRYPT_IMPL_HARDWARE_FLAG) != 0);
        }

        DWORD cbPub = 0;
        if (NCryptExportKey(hKey, 0, BCRYPT_ECCPUBLIC_BLOB, nullptr, nullptr, 0, &cbPub, 0) == ERROR_SUCCESS && cbPub > 0) {
            std::vector<BYTE> pub(cbPub);
            if (NCryptExportKey(hKey, 0, BCRYPT_ECCPUBLIC_BLOB, nullptr, pub.data(), cbPub, &cbPub, 0) == ERROR_SUCCESS) {
                outPubBlobHex = RawBytesToHex(pub.data(), cbPub);
            }
        }

        DWORD cbSig = 0;
        if (NCryptSignHash(hKey, nullptr, digest.data(), static_cast<DWORD>(digest.size()), nullptr, 0, &cbSig, 0) == ERROR_SUCCESS && cbSig > 0) {
            std::vector<BYTE> sig(cbSig);
            if (NCryptSignHash(hKey, nullptr, digest.data(), static_cast<DWORD>(digest.size()), sig.data(), cbSig, &cbSig, 0) == ERROR_SUCCESS) {
                outSigHex = RawBytesToHex(sig.data(), cbSig);
            }
        }
        NCryptFreeObject(hKey);
    }

    NCryptFreeObject(hProv);
    return !outPubBlobHex.empty() && !outSigHex.empty();
}

// Server-side cryptographic verification of TPM ECDSA P-256 signature using BCrypt
inline bool VerifyEcdsaP256Signature(const std::string& pubBlobHex, const std::string& challengeData, const std::string& sigHex) {
    auto pub = HexStrToBytes(pubBlobHex);
    auto sig = HexStrToBytes(sigHex);
    auto digest = Sha256RawBytes(challengeData);
    if (pub.empty() || sig.empty() || digest.size() != 32) return false;

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_KEY_HANDLE hKey = nullptr;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0))) return false;

    bool ok = false;
    if (BCRYPT_SUCCESS(BCryptImportKeyPair(hAlg, nullptr, BCRYPT_ECCPUBLIC_BLOB, &hKey,
                                           pub.data(), static_cast<ULONG>(pub.size()), 0))) {
        NTSTATUS st = BCryptVerifySignature(hKey, nullptr, digest.data(), static_cast<ULONG>(digest.size()),
                                            sig.data(), static_cast<ULONG>(sig.size()), 0);
        ok = BCRYPT_SUCCESS(st);
        BCryptDestroyKey(hKey);
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return ok;
}

} // namespace kry
