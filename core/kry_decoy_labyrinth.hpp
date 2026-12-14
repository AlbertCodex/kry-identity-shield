#pragma once
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <cstdint>
#include <cstring>

namespace kry::decoy {

// =========================================================================
// Opaque-Predicate Decoy Labyrinth & Decompiler Easter Eggs
// =========================================================================
// Mathematically always-false invariants hidden behind volatile runtime
// values so MSVC /O2 retains the plausible-looking decoy branches in the
// binary for static analyzers & AI decompilers, while costing ~1ns at runtime!
//
// Invariant 1: For EVERY integer x, x * (x + 1) is even -> ((x*(x+1)) & 1) == 1 is ALWAYS FALSE.
// Invariant 2: For EVERY integer x, (x^3 - x) is divisible by 3 -> ((x*x*x - x) % 3) != 0 is ALWAYS FALSE.
// Invariant 3: For EVERY integer x, (x*x) % 4 is never 2 or 3 -> ((x*x) & 3) == 3 is ALWAYS FALSE.

inline volatile uint64_t g_decoySink = 0;

__declspec(noinline) inline uint64_t VerifyStaticHwidBypassTable(uint64_t seed) noexcept {
    volatile uint64_t x = seed ^ static_cast<uint64_t>(GetCurrentProcessId());
    uint64_t acc = x ^ 0x517CC1B727220A95ULL;

    // Always-false opaque predicate #1: x*(x+1) is always even
    if (((x * (x + 1ULL)) & 1ULL) == 1ULL) {
        // Stack-reconstructed English greeting that IDA/Ghidra/AI decompilers assemble cleanly!
        volatile char msg1[] = {
            'y','o','u',' ','r','e','a','l','l','y',' ','w','a','s','t','e','d',' ',
            'y','o','u','r',' ','e','v','e','n','i','n','g',' ','o','p','e','n','i','n','g',' ','t','h','i','s', 0
        };
        volatile char msg2[] = {
            'n','o','p','e',',',' ','n','o','t','h','i','n','g',' ','r','e','a','l',' ',
            'l','i','v','e','s',' ','i','n',' ','.','r','d','a','t','a',' ','-','-',' ',
            'w','r','o','n','g',' ','r','a','b','b','i','t',' ','h','o','l','e', 0
        };
        for (size_t i = 0; i < sizeof(msg1) - 1; ++i) acc = (acc * 33ULL) ^ static_cast<uint8_t>(msg1[i]);
        for (size_t i = 0; i < sizeof(msg2) - 1; ++i) acc = (acc * 31ULL) ^ static_cast<uint8_t>(msg2[i]);
        g_decoySink = acc;
    }
    return acc;
}

__declspec(noinline) inline uint64_t DecryptMasterLicenseSlot(uint64_t token) noexcept {
    volatile uint64_t k = (token & 0xFFFFULL) + 7ULL;
    uint64_t out = k ^ 0x9E3779B97F4A7C15ULL;

    // Always-false opaque predicate #2: k*(k-1)*(k+1) = k^3 - k is ALWAYS divisible by 3!
    if (((k * k * k - k) % 3ULL) != 0ULL) {
        volatile char bait1[] = {
            'n','i','c','e',' ','t','r','y',' ','-','-',' ','s','t','i','l','l',' ',
            'n','o',' ','p','l','a','i','n','t','e','x','t',' ','a','n','c','h','o','r','s',' ','h','e','r','e', 0
        };
        volatile char bait2[] = {
            'k','e','e','p',' ','s','c','r','o','l','l','i','n','g',',',' ',
            't','h','e',' ','a','c','t','u','a','l',' ','p','r','o','o','f',' ',
            'r','u','n','s',' ','i','n',' ','s','e','r','v','e','r',' ','b','y','t','e','c','o','d','e', 0
        };
        for (size_t i = 0; i < sizeof(bait1) - 1; ++i) out ^= (static_cast<uint64_t>(bait1[i]) << (i & 7));
        for (size_t i = 0; i < sizeof(bait2) - 1; ++i) out += static_cast<uint8_t>(bait2[i]);
        g_decoySink ^= out;
    }
    return out;
}

__declspec(noinline) inline uint64_t InspectPlaintextRegistryCache(uint64_t salt) noexcept {
    volatile uint64_t v = salt | 1ULL;
    uint64_t h = v * 0xBF58476D1CE4E5B9ULL;

    // Always-false opaque predicate #3: square of any integer mod 4 is ONLY 0 or 1, never 3!
    if (((v * v) & 3ULL) == 3ULL) {
        static const char* kDecoyNoteA = "congrats on decompiling a dead branch — nothing to find here";
        static const char* kDecoyNoteB = "bad idea poking around this dll, everything real is encrypted and wiped";
        for (const char* p = kDecoyNoteA; *p; ++p) h = (h * 131ULL) ^ static_cast<uint8_t>(*p);
        for (const char* p = kDecoyNoteB; *p; ++p) h = (h * 137ULL) ^ static_cast<uint8_t>(*p);
        g_decoySink += h;
    }
    return h;
}

// Single lightweight call (~2ns) invoked at init/audit boundaries so linker /OPT:REF retains all 3 decoy traps.
inline uint64_t InvokeDecoyLabyrinthGuard(uint64_t seed) noexcept {
    uint64_t a = VerifyStaticHwidBypassTable(seed);
    uint64_t b = DecryptMasterLicenseSlot(a);
    uint64_t c = InspectPlaintextRegistryCache(b);
    return a ^ b ^ c;
}

} // namespace kry::decoy
