#pragma once
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

namespace kry::obf {

// Compile-time SplitMix64 keystream byte generator (unique per callsite & character index).
constexpr uint8_t KeyByte(uint64_t seed, size_t idx) noexcept {
    uint64_t z = seed + 0x9E3779B97F4A7C15ULL * (static_cast<uint64_t>(idx) + 1ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return static_cast<uint8_t>((z ^ (z >> 31)) & 0xFFu);
}

template <typename CharT, size_t N, uint64_t Seed>
struct EncryptedLiteral {
    std::array<uint16_t, N> enc{};

    consteval EncryptedLiteral(const CharT (&lit)[N]) noexcept {
        for (size_t i = 0; i < N; ++i) {
            uint16_t mask = static_cast<uint16_t>(KeyByte(Seed, i * 2)) |
                            (static_cast<uint16_t>(KeyByte(Seed, i * 2 + 1)) << 8);
            if constexpr (sizeof(CharT) == 1) {
                enc[i] = static_cast<uint8_t>(static_cast<uint8_t>(lit[i]) ^ static_cast<uint8_t>(mask & 0xFFu));
            } else {
                enc[i] = static_cast<uint16_t>(static_cast<uint16_t>(lit[i]) ^ mask);
            }
        }
    }
};

// RAII stack buffer: decrypts on construction, securely wipes stack memory via SecureZeroMemory on scope exit!
template <typename CharT, size_t N, uint64_t Seed>
class StackDecryptedString {
public:
    explicit StackDecryptedString(const EncryptedLiteral<CharT, N, Seed>& src) noexcept {
        volatile uint64_t runtimeSeed = Seed;
        for (size_t i = 0; i < N; ++i) {
            uint64_t s = runtimeSeed;
            uint16_t mask = static_cast<uint16_t>(KeyByte(s, i * 2)) |
                            (static_cast<uint16_t>(KeyByte(s, i * 2 + 1)) << 8);
            if constexpr (sizeof(CharT) == 1) {
                buf_[i] = static_cast<CharT>(static_cast<uint8_t>(src.enc[i]) ^ static_cast<uint8_t>(mask & 0xFFu));
            } else {
                buf_[i] = static_cast<CharT>(static_cast<uint16_t>(src.enc[i]) ^ mask);
            }
        }
    }

    ~StackDecryptedString() noexcept {
        SecureZeroMemory(buf_.data(), sizeof(buf_));
    }

    StackDecryptedString(const StackDecryptedString&) = delete;
    StackDecryptedString& operator=(const StackDecryptedString&) = delete;

    const CharT* c_str() const noexcept { return buf_.data(); }
    operator const CharT*() const noexcept { return buf_.data(); }
    std::basic_string<CharT> str() const { return std::basic_string<CharT>(buf_.data()); }

private:
    std::array<CharT, N> buf_{};
};

template <uint64_t Seed, typename CharT, size_t N>
__forceinline auto DecryptOnStack(const EncryptedLiteral<CharT, N, Seed>& lit) noexcept {
    return StackDecryptedString<CharT, N, Seed>(lit);
}

} // namespace kry::obf

// Usage:
//   KRY_OBF_W(L"SYSTEM\\CurrentControlSet\\...").c_str()   -> zero plaintext in .rdata, wiped at end of full-expression!
//   KRY_OBF_A("d3dcompiler_47.dll").c_str()
#define KRY_OBF_SEED(salt) (0xA5C3F19D2E4B7811ULL ^ (static_cast<uint64_t>(__LINE__) * 0x100000001B3ULL) ^ (static_cast<uint64_t>(__COUNTER__) * 0x9E3779B97F4A7C15ULL) ^ static_cast<uint64_t>(salt))

#define KRY_OBF_A(lit) \
    ([]() noexcept { \
        constexpr uint64_t kSeed = KRY_OBF_SEED(sizeof(lit)); \
        constexpr ::kry::obf::EncryptedLiteral<char, sizeof(lit), kSeed> kEnc(lit); \
        return ::kry::obf::DecryptOnStack<kSeed>(kEnc); \
    }())

#define KRY_OBF_W(lit) \
    ([]() noexcept { \
        constexpr uint64_t kSeed = KRY_OBF_SEED(sizeof(lit) * 3u); \
        constexpr ::kry::obf::EncryptedLiteral<wchar_t, sizeof(lit) / sizeof(wchar_t), kSeed> kEnc(lit); \
        return ::kry::obf::DecryptOnStack<kSeed>(kEnc); \
    }())
