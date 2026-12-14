#pragma once
#include <array>
#include <cstdint>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

namespace kry {

inline uint64_t MbaAdd(uint64_t a, uint64_t b) { return (a ^ b) + ((a & b) << 1); }
inline uint64_t MbaXor(uint64_t a, uint64_t b) { return (a | b) - (a & b); }
inline uint64_t MbaSub(uint64_t a, uint64_t b) { return (a ^ b) - ((~a & b) << 1); }
inline uint64_t RotL64(uint64_t v, unsigned r) {
    r &= 63u;
    return r ? ((v << r) | (v >> (64u - r))) : v;
}
inline uint32_t RotL32(uint32_t v, unsigned r) {
    r &= 31u;
    return r ? ((v << r) | (v >> (32u - r))) : v;
}

struct VmPrng {
    uint64_t s;
    explicit VmPrng(uint64_t seed) : s(seed ^ 0x9E3779B97F4A7C15ULL) {}
    uint64_t Next64() {
        s += 0x9E3779B97F4A7C15ULL;
        uint64_t z = s;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
    uint32_t Next32() { return static_cast<uint32_t>(Next64() >> 32); }
    uint8_t  Next8()  { return static_cast<uint8_t>(Next64() >> 56); }
};

// 5 Distinct Nested Virtual Machine Architectures:
//   L0: Feistel / Dynamic S-Box Dispatch VM (operand-stream masked)
//   L1: Stack-Based MBA VM (dead-stack chaff + rolling opcode keystream)
//   L2: 8-Register Permuted MBA VM (randomized register indices + opaque predicates)
//   L3: Control-Flow-Flattened State Machine VM (shuffled real + fake dead states)
//   L4: Shuffled Ephemeral Check & Attestation VM (binds L0..L3 pathDigest into SHA-256)
enum class L0Sem : uint8_t {
    InitHalves = 0, FeistelRound, SboxSubLo, SwapHalves, DeadDecoy, DecodeL1, Halt, Count
};
enum class L1Sem : uint8_t {
    PushNonce = 0, PushImm32, Dup, Swap, Drop, MbaAdd, MbaXor, MbaSub, RotL, DecodeL2, Halt, Count
};
enum class L2Sem : uint8_t {
    LoadNonce = 0, LoadImm32, Mov, MbaAddReg, MbaXorReg, MbaSubReg, RotLReg, OpaqueSalt, JunkMix, DecodeL3, Halt, Count
};
enum class L3Sem : uint8_t {
    SelfTextCrc = 0, DirectAntiDebug, NtdllStubVerify, TpmClockMix, HandleAuditMix, GamePipeMix, AmbientVectorProbe, ChaffNoop, FinalizeProof, Count
};

struct DynamicOpcodeTable {
    std::array<uint8_t, 256> semToWire{};
    std::array<uint8_t, 256> wireToSem{};
};

inline std::array<uint8_t, 256> BuildDynamicSbox(uint64_t seed) {
    std::array<uint8_t, 256> box{};
    for (int i = 0; i < 256; ++i) box[i] = static_cast<uint8_t>(i);
    VmPrng rng(seed);
    for (int i = 255; i > 0; --i) {
        int j = static_cast<int>(rng.Next64() % static_cast<uint64_t>(i + 1));
        std::swap(box[i], box[j]);
    }
    return box;
}

inline uint32_t ApplySbox32(uint32_t v, const std::array<uint8_t, 256>& sbox) {
    return static_cast<uint32_t>(sbox[v & 0xFFu]) |
           (static_cast<uint32_t>(sbox[(v >> 8) & 0xFFu]) << 8) |
           (static_cast<uint32_t>(sbox[(v >> 16) & 0xFFu]) << 16) |
           (static_cast<uint32_t>(sbox[(v >> 24) & 0xFFu]) << 24);
}

inline DynamicOpcodeTable BuildDynamicOpcodeTable(uint64_t layerSeed, uint8_t semanticCount) {
    DynamicOpcodeTable t;
    t.wireToSem.fill(0xFFu);
    auto pool = BuildDynamicSbox(layerSeed);
    for (uint8_t s = 0; s < semanticCount; ++s) {
        uint8_t w = pool[s];
        t.semToWire[s] = w;
        t.wireToSem[w] = s;
    }
    return t;
}

inline std::vector<uint8_t> StreamXorBytes(const std::vector<uint8_t>& in, uint64_t key) {
    std::vector<uint8_t> out = in;
    VmPrng rng(key);
    for (size_t i = 0; i < out.size(); ++i) out[i] ^= rng.Next8();
    return out;
}

inline void AppendU32LE(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back(static_cast<uint8_t>(x & 0xFFu));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xFFu));
    v.push_back(static_cast<uint8_t>((x >> 16) & 0xFFu));
    v.push_back(static_cast<uint8_t>((x >> 24) & 0xFFu));
}
inline uint32_t ReadU32LE(const std::vector<uint8_t>& v, size_t off) {
    return static_cast<uint32_t>(v[off]) | (static_cast<uint32_t>(v[off + 1]) << 8) |
           (static_cast<uint32_t>(v[off + 2]) << 16) | (static_cast<uint32_t>(v[off + 3]) << 24);
}
inline void AppendU16LE(std::vector<uint8_t>& v, uint16_t x) {
    v.push_back(static_cast<uint8_t>(x & 0xFFu));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xFFu));
}
inline uint16_t ReadU16LE(const std::vector<uint8_t>& v, size_t off) {
    return static_cast<uint16_t>(v[off]) | (static_cast<uint16_t>(v[off + 1]) << 8);
}

inline uint8_t AdvanceRollingByte(uint64_t& rollingKey, uint8_t plainByte) {
    rollingKey = (rollingKey * 6364136223846793005ULL + 1442695040888963407ULL) ^ (static_cast<uint64_t>(plainByte) << 17);
    return static_cast<uint8_t>((rollingKey >> 40) & 0xFFu);
}

// Server-side ground-truth specification of a generated 5-layer nested VM capsule.
// Independently tracks all layer keys (L0->L1->L2->L3_CFF->L4) and the cumulative pathDigest
// so skipping ANY layer or state-machine hop invalidates the final cryptographic proof!
struct VmCapsuleSpec {
    uint64_t             sessionNonce = 0;
    uint64_t             l1Key = 0;
    uint64_t             l2Key = 0;
    uint64_t             l3Key = 0;
    uint64_t             l4Key = 0;
    uint64_t             pathDigest = 0;
    uint16_t             sliceSeed = 0;
    uint8_t              ntdllApiIdx = 0;
    uint8_t              rotatedVectorId = 0;
    std::vector<L3Sem>   l3Sequence;
    std::vector<uint8_t> chaffOperands;
    std::vector<uint8_t> capsuleBytes;
};

inline std::string BuildExpectedCleanVmTranscript(
    const VmCapsuleSpec& spec,
    uint32_t expectedSelfTextCrc,
    uint32_t tpmResetCount,
    const std::string& saltedTpmAnchor12,
    const std::string& expectedGameToken,
    const std::string& expectedRotatedVecVal12) {

    std::ostringstream acc;
    acc << std::hex << spec.sessionNonce << "|L5|" << spec.l4Key << "|PD=" << spec.pathDigest << "|";

    size_t chaffIdx = 0;
    for (L3Sem op : spec.l3Sequence) {
        switch (op) {
            case L3Sem::SelfTextCrc:
                acc << "T:" << expectedSelfTextCrc << ":" << spec.sliceSeed << "|";
                break;
            case L3Sem::DirectAntiDebug:
                acc << "D:0|";
                break;
            case L3Sem::NtdllStubVerify:
                acc << "N:" << static_cast<int>(spec.ntdllApiIdx) << ":1|";
                break;
            case L3Sem::TpmClockMix:
                acc << "M:" << tpmResetCount << ":" << saltedTpmAnchor12 << "|";
                break;
            case L3Sem::HandleAuditMix:
                acc << "H:0|";
                break;
            case L3Sem::GamePipeMix:
                acc << "G:" << expectedGameToken << "|";
                break;
            case L3Sem::AmbientVectorProbe:
                acc << "V:" << static_cast<int>(spec.rotatedVectorId) << ":" << expectedRotatedVecVal12 << "|";
                break;
            case L3Sem::ChaffNoop: {
                uint8_t c = (chaffIdx < spec.chaffOperands.size()) ? spec.chaffOperands[chaffIdx++] : 0;
                acc << "C:" << static_cast<int>(c & 0x1Fu) << "|";
                break;
            }
            case L3Sem::FinalizeProof:
                acc << "F:0";
                break;
            default:
                break;
        }
    }
    return acc.str();
}

inline VmCapsuleSpec BuildNested3LayerVmCapsuleWithSpec(uint64_t sessionNonce, uint32_t rotationMask) {
    VmCapsuleSpec spec;
    spec.sessionNonce = sessionNonce;
    spec.sliceSeed = static_cast<uint16_t>(sessionNonce & 0xFFFFu);
    spec.ntdllApiIdx = static_cast<uint8_t>((sessionNonce + rotationMask) % 5u);
    spec.rotatedVectorId = static_cast<uint8_t>((sessionNonce ^ rotationMask) % 6u);

    VmPrng gen(sessionNonce ^ (static_cast<uint64_t>(rotationMask) << 32) ^ 0xA24BAED4963EE407ULL);
    uint64_t pathDigest = sessionNonce ^ 0x7172737475767778ULL;

    // ==================== LAYER 0: Feistel / Dynamic S-Box VM ====================
    auto l0Tbl  = BuildDynamicOpcodeTable(sessionNonce ^ 0x0A1B2C3D4E5F6071ULL, static_cast<uint8_t>(L0Sem::Count));
    auto l0Sbox = BuildDynamicSbox(sessionNonce ^ 0xF0E1D2C3B4A59687ULL);
    std::vector<uint8_t> l0Plain;
    uint64_t l0Roll = sessionNonce ^ 0xFACEB00C11223344ULL;

    auto emitL0Byte = [&](uint8_t raw) {
        uint8_t mask = static_cast<uint8_t>((l0Roll >> 40) & 0xFFu);
        l0Plain.push_back(raw ^ mask);
        AdvanceRollingByte(l0Roll, raw);
    };
    auto emitL0Op = [&](L0Sem sem) {
        emitL0Byte(l0Tbl.semToWire[static_cast<uint8_t>(sem)]);
    };
    auto emitL0U32 = [&](uint32_t val) {
        emitL0Byte(static_cast<uint8_t>(val & 0xFFu));
        emitL0Byte(static_cast<uint8_t>((val >> 8) & 0xFFu));
        emitL0Byte(static_cast<uint8_t>((val >> 16) & 0xFFu));
        emitL0Byte(static_cast<uint8_t>((val >> 24) & 0xFFu));
    };

    emitL0Op(L0Sem::InitHalves);
    uint32_t lo = static_cast<uint32_t>(sessionNonce & 0xFFFFFFFFu);
    uint32_t hi = static_cast<uint32_t>(sessionNonce >> 32);

    int l0Rounds = 4 + static_cast<int>(gen.Next32() % 4u);
    for (int r = 0; r < l0Rounds; ++r) {
        if ((gen.Next8() & 1u) != 0) {
            emitL0Op(L0Sem::DeadDecoy);
            emitL0U32(gen.Next32());
        }
        uint32_t rk = gen.Next32();
        uint8_t rot = static_cast<uint8_t>(3 + (gen.Next8() % 23));
        emitL0Op(L0Sem::FeistelRound);
        emitL0U32(rk);
        emitL0Byte(rot);
        uint32_t f = ApplySbox32(RotL32(lo ^ rk, rot), l0Sbox);
        uint32_t nextLo = hi ^ f;
        hi = lo;
        lo = nextLo;

        if ((gen.Next8() & 1u) != 0) {
            emitL0Op(L0Sem::SboxSubLo);
            lo = ApplySbox32(lo, l0Sbox);
        }
        if ((gen.Next8() & 1u) != 0) {
            emitL0Op(L0Sem::SwapHalves);
            std::swap(lo, hi);
        }
    }
    spec.l1Key = (static_cast<uint64_t>(hi) << 32) | static_cast<uint64_t>(lo);
    pathDigest = MbaXor(RotL64(pathDigest, 11), spec.l1Key);

    // ==================== LAYER 1: Stack-Based MBA VM ====================
    auto l1Tbl = BuildDynamicOpcodeTable(spec.l1Key ^ 0x1111222233334444ULL, static_cast<uint8_t>(L1Sem::Count));
    std::vector<uint8_t> l1Plain;
    uint64_t l1Roll = spec.l1Key ^ 0xCAFEBABE12345678ULL;
    auto emitL1 = [&](L1Sem sem) {
        uint8_t wire = l1Tbl.semToWire[static_cast<uint8_t>(sem)];
        uint8_t mask = static_cast<uint8_t>((l1Roll >> 40) & 0xFFu);
        l1Plain.push_back(wire ^ mask);
        AdvanceRollingByte(l1Roll, wire);
    };

    emitL1(L1Sem::PushNonce);
    uint64_t accL2Key = spec.l1Key;

    int l1Steps = 3 + static_cast<int>(gen.Next32() % 4u);
    for (int s = 0; s < l1Steps; ++s) {
        if ((gen.Next8() & 1u) != 0) {
            emitL1(L1Sem::PushImm32); AppendU32LE(l1Plain, gen.Next32());
            emitL1(L1Sem::PushImm32); AppendU32LE(l1Plain, gen.Next32());
            emitL1(L1Sem::MbaXor);
            emitL1(L1Sem::Drop);
        }
        uint32_t opPick = gen.Next32() % 4u;
        if (opPick == 0) {
            uint32_t imm = gen.Next32();
            emitL1(L1Sem::PushImm32); AppendU32LE(l1Plain, imm);
            emitL1(L1Sem::MbaAdd);
            accL2Key = MbaAdd(accL2Key, imm);
        } else if (opPick == 1) {
            uint32_t imm = gen.Next32();
            emitL1(L1Sem::PushImm32); AppendU32LE(l1Plain, imm);
            if (gen.Next8() & 1u) emitL1(L1Sem::Swap);
            emitL1(L1Sem::MbaXor);
            accL2Key = MbaXor(accL2Key, imm);
        } else if (opPick == 2) {
            uint32_t imm = gen.Next32();
            emitL1(L1Sem::PushImm32); AppendU32LE(l1Plain, imm);
            emitL1(L1Sem::MbaSub);
            accL2Key = MbaSub(accL2Key, imm);
        } else {
            uint8_t r = static_cast<uint8_t>(3 + (gen.Next8() % 29));
            emitL1(L1Sem::RotL); l1Plain.push_back(r);
            accL2Key = RotL64(accL2Key, r);
        }
    }
    spec.l2Key = accL2Key;
    pathDigest = MbaAdd(RotL64(pathDigest, 7), spec.l2Key);

    // ==================== LAYER 2: 8-Register Permuted MBA VM ====================
    auto l2Tbl = BuildDynamicOpcodeTable(spec.l2Key ^ 0x5555666677778888ULL, static_cast<uint8_t>(L2Sem::Count));
    std::array<uint8_t, 8> regPerm = { 0, 1, 2, 3, 4, 5, 6, 7 };
    for (int i = 7; i > 0; --i) {
        int j = static_cast<int>(gen.Next32() % static_cast<uint32_t>(i + 1));
        std::swap(regPerm[i], regPerm[j]);
    }
    const uint8_t rAcc = regPerm[0], rTmp1 = regPerm[1], rTmp2 = regPerm[2], rJunk = regPerm[3];

    std::vector<uint8_t> l2Plain;
    uint64_t l2Roll = spec.l2Key ^ 0xDEADBEEF87654321ULL;
    auto emitL2 = [&](L2Sem sem) {
        uint8_t wire = l2Tbl.semToWire[static_cast<uint8_t>(sem)];
        uint8_t mask = static_cast<uint8_t>((l2Roll >> 40) & 0xFFu);
        l2Plain.push_back(wire ^ mask);
        AdvanceRollingByte(l2Roll, wire);
    };

    emitL2(L2Sem::LoadNonce); l2Plain.push_back(rAcc);
    uint64_t accL3Key = spec.l2Key;
    emitL2(L2Sem::Mov); l2Plain.push_back(rJunk); l2Plain.push_back(rAcc);

    int l2Steps = 4 + static_cast<int>(gen.Next32() % 4u);
    for (int s = 0; s < l2Steps; ++s) {
        if ((gen.Next8() & 1u) != 0) { emitL2(L2Sem::OpaqueSalt); l2Plain.push_back(rAcc); l2Plain.push_back(rJunk); }
        if ((gen.Next8() & 1u) != 0) { emitL2(L2Sem::JunkMix); l2Plain.push_back(rJunk); AppendU32LE(l2Plain, gen.Next32()); }
        uint32_t pick = gen.Next32() % 4u;
        if (pick == 0) {
            uint32_t imm = gen.Next32();
            emitL2(L2Sem::LoadImm32); l2Plain.push_back(rTmp1); AppendU32LE(l2Plain, imm);
            emitL2(L2Sem::MbaAddReg); l2Plain.push_back(rAcc);  l2Plain.push_back(rTmp1);
            accL3Key = MbaAdd(accL3Key, imm);
        } else if (pick == 1) {
            uint32_t imm = gen.Next32();
            emitL2(L2Sem::LoadImm32); l2Plain.push_back(rTmp2); AppendU32LE(l2Plain, imm);
            emitL2(L2Sem::MbaXorReg); l2Plain.push_back(rAcc);  l2Plain.push_back(rTmp2);
            accL3Key = MbaXor(accL3Key, imm);
        } else if (pick == 2) {
            uint32_t imm = gen.Next32();
            emitL2(L2Sem::LoadImm32); l2Plain.push_back(rTmp1); AppendU32LE(l2Plain, imm);
            emitL2(L2Sem::MbaSubReg); l2Plain.push_back(rAcc);  l2Plain.push_back(rTmp1);
            accL3Key = MbaSub(accL3Key, imm);
        } else {
            uint8_t rot = static_cast<uint8_t>(5 + (gen.Next8() % 27));
            emitL2(L2Sem::RotLReg); l2Plain.push_back(rAcc); l2Plain.push_back(rot);
            accL3Key = RotL64(accL3Key, rot);
        }
    }
    spec.l3Key = accL3Key;
    pathDigest = MbaXor(RotL64(pathDigest, 13), spec.l3Key);

    // ==================== LAYER 3: Control-Flow-Flattened State Machine VM (Real + Dead States) ====================
    struct CffBlock {
        uint8_t  stateId = 0;
        uint8_t  opKind = 0;      // 0=MbaAdd, 1=MbaXor, 2=MbaSub, 3=RotL+Xor
        uint32_t imm32 = 0;
        uint8_t  nextMasked = 0;  // nextState ^ (accL4Key & 0xFF)
    };
    int realCount = 5 + static_cast<int>(gen.Next32() % 4u); // 5..8 real states
    int deadCount = 4 + static_cast<int>(gen.Next32() % 4u); // 4..7 fake decoy states
    int totalIds  = realCount + deadCount + 1;               // +1 for exitState
    auto idPool = BuildDynamicSbox(spec.l3Key ^ 0x33445566778899AAULL);
    std::vector<uint8_t> realIds(realCount);
    for (int i = 0; i < realCount; ++i) realIds[i] = idPool[i];
    uint8_t exitState = idPool[realCount];
    std::vector<uint8_t> deadIds(deadCount);
    for (int i = 0; i < deadCount; ++i) deadIds[i] = idPool[realCount + 1 + i];

    uint64_t accL4Key = spec.l3Key;
    std::vector<CffBlock> blocks;
    blocks.reserve(realCount + deadCount);
    for (int i = 0; i < realCount; ++i) {
        CffBlock blk;
        blk.stateId = realIds[i];
        blk.opKind = static_cast<uint8_t>(gen.Next32() % 4u);
        blk.imm32 = gen.Next32();
        if (blk.opKind == 0)      accL4Key = MbaAdd(accL4Key, blk.imm32);
        else if (blk.opKind == 1) accL4Key = MbaXor(accL4Key, blk.imm32);
        else if (blk.opKind == 2) accL4Key = MbaSub(accL4Key, blk.imm32);
        else                      accL4Key = MbaXor(RotL64(accL4Key, (blk.imm32 % 29u) + 3u), blk.imm32);
        pathDigest = MbaAdd(RotL64(pathDigest, 5), (static_cast<uint64_t>(blk.stateId) << 24) ^ accL4Key);
        uint8_t nextSt = (i + 1 < realCount) ? realIds[i + 1] : exitState;
        blk.nextMasked = nextSt ^ static_cast<uint8_t>(accL4Key & 0xFFu);
        blocks.push_back(blk);
    }
    for (int i = 0; i < deadCount; ++i) {
        CffBlock fake;
        fake.stateId = deadIds[i];
        fake.opKind = static_cast<uint8_t>(gen.Next32() % 4u);
        fake.imm32 = gen.Next32();
        fake.nextMasked = idPool[gen.Next32() % static_cast<uint32_t>(totalIds)];
        blocks.push_back(fake);
    }
    // Shuffle real + dead state blocks together in bytecode memory
    for (int i = static_cast<int>(blocks.size()) - 1; i > 0; --i) {
        int j = static_cast<int>(gen.Next32() % static_cast<uint32_t>(i + 1));
        std::swap(blocks[i], blocks[j]);
    }

    spec.l4Key = accL4Key;
    spec.pathDigest = pathDigest;

    // ==================== LAYER 4: Shuffled Ephemeral Check & Attestation VM ====================
    auto l4Tbl = BuildDynamicOpcodeTable(spec.l4Key ^ 0x9999AAAABBBBCCCCULL, static_cast<uint8_t>(L3Sem::Count));
    std::vector<uint8_t> l4Plain;
    uint64_t l4Roll = spec.l4Key ^ 0x0F1E2D3C4B5A6978ULL;
    auto emitL4 = [&](L3Sem sem) {
        spec.l3Sequence.push_back(sem);
        uint8_t wire = l4Tbl.semToWire[static_cast<uint8_t>(sem)];
        uint8_t mask = static_cast<uint8_t>((l4Roll >> 40) & 0xFFu);
        l4Plain.push_back(wire ^ mask);
        AdvanceRollingByte(l4Roll, wire);
    };

    std::array<L3Sem, 7> checkOrder = {
        L3Sem::SelfTextCrc, L3Sem::DirectAntiDebug, L3Sem::NtdllStubVerify,
        L3Sem::TpmClockMix, L3Sem::HandleAuditMix,  L3Sem::GamePipeMix,
        L3Sem::AmbientVectorProbe
    };
    for (int i = 6; i > 0; --i) {
        int j = static_cast<int>(gen.Next32() % static_cast<uint32_t>(i + 1));
        std::swap(checkOrder[i], checkOrder[j]);
    }
    for (L3Sem chk : checkOrder) {
        if ((gen.Next8() & 1u) != 0) {
            uint8_t chaff = gen.Next8();
            spec.chaffOperands.push_back(chaff);
            emitL4(L3Sem::ChaffNoop);
            l4Plain.push_back(chaff);
        }
        emitL4(chk);
        if (chk == L3Sem::SelfTextCrc)            AppendU16LE(l4Plain, spec.sliceSeed);
        else if (chk == L3Sem::NtdllStubVerify)   l4Plain.push_back(spec.ntdllApiIdx);
        else if (chk == L3Sem::AmbientVectorProbe)l4Plain.push_back(spec.rotatedVectorId);
    }
    emitL4(L3Sem::FinalizeProof);

    // Serialize L3 CFF State Machine + encrypted L4 payload inside it
    auto l4Enc = StreamXorBytes(l4Plain, spec.l4Key);
    std::vector<uint8_t> l3CffPlain;
    l3CffPlain.push_back(realIds[0]);                                  // entryState
    l3CffPlain.push_back(exitState);                                   // exitState
    l3CffPlain.push_back(static_cast<uint8_t>(blocks.size()));         // blockCount (real + dead)
    l3CffPlain.push_back(static_cast<uint8_t>(deadCount));             // telemetry count
    for (const auto& b : blocks) {
        l3CffPlain.push_back(b.stateId);
        l3CffPlain.push_back(b.opKind);
        AppendU32LE(l3CffPlain, b.imm32);
        l3CffPlain.push_back(b.nextMasked);
    }
    AppendU16LE(l3CffPlain, static_cast<uint16_t>(l4Enc.size()));
    l3CffPlain.insert(l3CffPlain.end(), l4Enc.begin(), l4Enc.end());

    // Nest L3_CFF inside L2
    auto l3Enc = StreamXorBytes(l3CffPlain, spec.l3Key);
    emitL2(L2Sem::DecodeL3); l2Plain.push_back(rAcc);
    AppendU16LE(l2Plain, static_cast<uint16_t>(l3Enc.size()));
    l2Plain.insert(l2Plain.end(), l3Enc.begin(), l3Enc.end());
    emitL2(L2Sem::Halt);

    // Nest L2 inside L1
    auto l2Enc = StreamXorBytes(l2Plain, spec.l2Key);
    emitL1(L1Sem::DecodeL2);
    AppendU16LE(l1Plain, static_cast<uint16_t>(l2Enc.size()));
    l1Plain.insert(l1Plain.end(), l2Enc.begin(), l2Enc.end());
    emitL1(L1Sem::Halt);

    // Nest L1 inside L0 (Feistel/S-Box)
    auto l1Enc = StreamXorBytes(l1Plain, spec.l1Key);
    emitL0Op(L0Sem::DecodeL1);
    emitL0Byte(static_cast<uint8_t>(l1Enc.size() & 0xFFu));
    emitL0Byte(static_cast<uint8_t>((l1Enc.size() >> 8) & 0xFFu));
    l0Plain.insert(l0Plain.end(), l1Enc.begin(), l1Enc.end());
    emitL0Op(L0Sem::Halt);

    spec.capsuleBytes = StreamXorBytes(l0Plain, sessionNonce ^ 0xD6E8FEB86659FD93ULL);
    return spec;
}

inline std::vector<uint8_t> BuildNested3LayerVmCapsule(uint64_t sessionNonce, uint32_t rotationMask) {
    return BuildNested3LayerVmCapsuleWithSpec(sessionNonce, rotationMask).capsuleBytes;
}

inline std::string VmBytesToHex(const std::vector<uint8_t>& b) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (uint8_t x : b) oss << std::setw(2) << static_cast<unsigned int>(x);
    return oss.str();
}

} // namespace kry
