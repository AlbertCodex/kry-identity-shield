#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <Psapi.h>
#include <TlHelp32.h>
#include <bcrypt.h>
#include <intrin.h>

#include "kry_vm.hpp"
#include "kry_crypto.hpp"
#include "env_sensor.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <unordered_map>
#include <vector>

extern "C" {
    int32_t KrySyscall4(uint32_t ssn, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4);
    int32_t KrySyscall5(uint32_t ssn, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5);
}

namespace kry {

namespace {

constexpr int32_t KRY_NT_SUCCESS = 0;
constexpr int32_t KRY_STATUS_INFO_LEN_MISMATCH = static_cast<int32_t>(0xC0000004L);

struct SYSTEM_HANDLE_TABLE_ENTRY_EX_VM {
    PVOID     Object;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR HandleValue;
    ULONG     GrantedAccess;
    USHORT    CreatorBackTraceIndex;
    USHORT    ObjectTypeIndex;
    ULONG     HandleAttributes;
    ULONG     Reserved;
};

struct SYSTEM_HANDLE_INFO_EX_VM {
    ULONG_PTR NumberOfHandles;
    ULONG_PTR Reserved;
    SYSTEM_HANDLE_TABLE_ENTRY_EX_VM Handles[1];
};

std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int len = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (len <= 0) return {};
    std::string out(len, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), out.data(), len, nullptr, nullptr);
    return out;
}

std::string ToLowerAscii(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

uint32_t ComputeCrc32(const BYTE* data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
        }
    }
    return ~crc;
}

DWORD RvaToFileOff(DWORD rva, const IMAGE_SECTION_HEADER* secs, WORD numSecs, size_t maxSz) {
    for (WORD i = 0; i < numSecs; ++i) {
        DWORD va = secs[i].VirtualAddress;
        DWORD span = (std::max)(secs[i].Misc.VirtualSize, secs[i].SizeOfRawData);
        if (rva >= va && rva < va + span) {
            DWORD off = rva - va + secs[i].PointerToRawData;
            return (off < maxSz) ? off : 0;
        }
    }
    return 0;
}

bool ResolveCleanNtdllSsn(const char* funcName, uint32_t& outSsn, bool* outInMemMatchesDisk = nullptr) {
    outSsn = 0xFFFFFFFFu;
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (!hNtdll) return false;

    wchar_t path[MAX_PATH]{};
    if (!GetModuleFileNameW(hNtdll, path, MAX_PATH)) return false;

    HANDLE hFile = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return false;

    LARGE_INTEGER fsz{};
    if (!GetFileSizeEx(hFile, &fsz) || fsz.QuadPart < sizeof(IMAGE_DOS_HEADER)) {
        CloseHandle(hFile);
        return false;
    }

    HANDLE hMap = CreateFileMappingW(hFile, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (!hMap) {
        CloseHandle(hFile);
        return false;
    }

    const auto* base = static_cast<const BYTE*>(MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 0));
    bool found = false;
    if (base) {
        size_t maxSz = static_cast<size_t>(fsz.QuadPart);
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
        if (dos->e_magic == IMAGE_DOS_SIGNATURE && static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) <= maxSz) {
            const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
            if (nt->Signature == IMAGE_NT_SIGNATURE) {
                DWORD expRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
                WORD numSecs = nt->FileHeader.NumberOfSections;
                const auto* secs = IMAGE_FIRST_SECTION(nt);
                DWORD expOff = RvaToFileOff(expRva, secs, numSecs, maxSz);
                if (expOff && expOff + sizeof(IMAGE_EXPORT_DIRECTORY) <= maxSz) {
                    const auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(base + expOff);
                    DWORD nOff = RvaToFileOff(exp->AddressOfNames, secs, numSecs, maxSz);
                    DWORD oOff = RvaToFileOff(exp->AddressOfNameOrdinals, secs, numSecs, maxSz);
                    DWORD fOff = RvaToFileOff(exp->AddressOfFunctions, secs, numSecs, maxSz);
                    if (nOff && oOff && fOff) {
                        const auto* names = reinterpret_cast<const DWORD*>(base + nOff);
                        const auto* ords  = reinterpret_cast<const WORD*>(base + oOff);
                        const auto* funcs = reinterpret_cast<const DWORD*>(base + fOff);
                        for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
                            DWORD strOff = RvaToFileOff(names[i], secs, numSecs, maxSz);
                            if (!strOff) continue;
                            if (std::strcmp(reinterpret_cast<const char*>(base + strOff), funcName) == 0) {
                                WORD ord = ords[i];
                                if (ord < exp->NumberOfFunctions) {
                                    DWORD fnRva = funcs[ord];
                                    DWORD fnOff = RvaToFileOff(fnRva, secs, numSecs, maxSz);
                                    if (fnOff && fnOff + 16 <= maxSz) {
                                        const BYTE* diskStub = base + fnOff;
                                        const BYTE* memStub  = reinterpret_cast<const BYTE*>(hNtdll) + fnRva;
                                        if (diskStub[0] == 0x4C && diskStub[1] == 0x8B && diskStub[2] == 0xD1 && diskStub[3] == 0xB8) {
                                            std::memcpy(&outSsn, diskStub + 4, sizeof(uint32_t));
                                            found = true;
                                        }
                                        if (outInMemMatchesDisk) {
                                            *outInMemMatchesDisk = (std::memcmp(diskStub, memStub, 16) == 0);
                                        }
                                    }
                                }
                                break;
                            }
                        }
                    }
                }
            }
        }
        UnmapViewOfFile(base);
    }

    CloseHandle(hMap);
    CloseHandle(hFile);
    return found;
}

bool GetSelfTextSection(const BYTE*& outStart, size_t& outSize) {
    outStart = nullptr;
    outSize = 0;
    HMODULE hSelf = GetModuleHandleW(nullptr);
    if (!hSelf) return false;
    const auto* base = reinterpret_cast<const BYTE*>(hSelf);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    const auto* secs = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (std::memcmp(secs[i].Name, ".text", 5) == 0) {
            outStart = base + secs[i].VirtualAddress;
            outSize = secs[i].Misc.VirtualSize;
            return outSize > 0;
        }
    }
    return false;
}

uint32_t g_baselineTextCrc = 0;
bool g_baselineTextSet = false;

// --- Layer 4 (Dynamic Polymorphic Check & Attestation VM - verifies L0..L3 PathDigest) ---
void ExecuteLayer4CheckVm(const std::vector<uint8_t>& code, uint64_t l4Key, uint64_t pathDigest, const VmExecContext& ctx, VmExecResult& res, std::string& outOrderTag) {
    res.layersExecuted = (std::max)(res.layersExecuted, 5);
    auto tbl = BuildDynamicOpcodeTable(l4Key ^ 0x9999AAAABBBBCCCCULL, static_cast<uint8_t>(L3Sem::Count));
    uint64_t roll = l4Key ^ 0x0F1E2D3C4B5A6978ULL;

    std::ostringstream acc;
    acc << std::hex << ctx.sessionNonce << "|L5|" << l4Key << "|PD=" << pathDigest << "|";

    static const char* kStubTable[] = {
        "NtReadVirtualMemory", "NtWriteVirtualMemory", "NtOpenProcess",
        "NtQuerySystemInformation", "NtProtectVirtualMemory"
    };

    size_t ip = 0;
    while (ip < code.size()) {
        uint8_t mask = static_cast<uint8_t>((roll >> 40) & 0xFFu);
        uint8_t wire = code[ip++] ^ mask;
        AdvanceRollingByte(roll, wire);
        uint8_t sem = tbl.wireToSem[wire];
        if (sem == 0xFFu) return;
        res.l4OpcodesRun++;

        switch (static_cast<L3Sem>(sem)) {
            case L3Sem::SelfTextCrc: {
                if (ip + 2 > code.size()) return;
                uint16_t sliceSeed = static_cast<uint16_t>(code[ip]) | (static_cast<uint16_t>(code[ip + 1]) << 8);
                ip += 2;
                outOrderTag += "T";
                res.selfDef = RunSelfDefenseAudit();
                if (!res.selfDef.textCrcOk) res.tamperFlags |= 0x01u;
                acc << "T:" << res.selfDef.textCrc32 << ":" << sliceSeed << "|";
                break;
            }
            case L3Sem::DirectAntiDebug: {
                outOrderTag += "D";
                if (!res.selfDef.directSyscallsUsed) res.selfDef = RunSelfDefenseAudit();
                if (res.selfDef.pebDebugged || res.selfDef.pebNtGlobalDebug ||
                    res.selfDef.directDebugPort || res.selfDef.directDebugFlags ||
                    res.selfDef.directDebugObject || res.selfDef.hwBreakpoints ||
                    res.selfDef.instrumentationCallback) {
                    res.tamperFlags |= 0x02u;
                }
                acc << "D:" << (res.tamperFlags & 0x02u) << "|";
                break;
            }
            case L3Sem::NtdllStubVerify: {
                if (ip + 1 > code.size()) return;
                uint8_t idx = code[ip++] % 5u;
                outOrderTag += "N";
                uint32_t ssn = 0;
                bool clean = true;
                if (ResolveCleanNtdllSsn(kStubTable[idx], ssn, &clean) && !clean) {
                    res.tamperFlags |= 0x04u;
                }
                acc << "N:" << static_cast<int>(idx) << ":" << (clean ? 1 : 0) << "|";
                break;
            }
            case L3Sem::TpmClockMix: {
                outOrderTag += "M";
                acc << "M:" << ctx.tpmResetCount << ":" << ctx.tpmEkAnchor.substr(0, (std::min<size_t>)(12, ctx.tpmEkAnchor.size())) << "|";
                break;
            }
            case L3Sem::HandleAuditMix: {
                outOrderTag += "H";
                res.foreignVmHandles = AuditForeignVmHandlesDirectSyscall(
                    ctx.targetGamePid, res.foreignHandleHolders, &res.scrutinyHandleHolders, &res.allowlistedHandles);
                res.scrutinyHandles = static_cast<int>(res.scrutinyHandleHolders.size());
                if (res.foreignVmHandles > 0) res.tamperFlags |= 0x08u;
                acc << "H:" << res.foreignVmHandles << "|";
                break;
            }
            case L3Sem::GamePipeMix: {
                outOrderTag += "G";
                acc << "G:" << ctx.gamePipeToken << "|";
                break;
            }
            case L3Sem::AmbientVectorProbe: {
                if (ip >= code.size()) return;
                uint8_t vid = code[ip++] % 6u;
                outOrderTag += ("V" + std::to_string(static_cast<int>(vid)));
                std::string val = ctx.liveVectorProbe
                    ? ctx.liveVectorProbe(vid)
                    : ctx.rotatedVectorValues[vid];
                acc << "V:" << static_cast<int>(vid) << ":"
                    << val.substr(0, (std::min<size_t>)(12, val.size())) << "|";
                break;
            }
            case L3Sem::ChaffNoop: {
                if (ip >= code.size()) return;
                uint8_t chaff = code[ip++];
                acc << "C:" << static_cast<int>(chaff & 0x1Fu) << "|";
                break;
            }
            case L3Sem::FinalizeProof: {
                acc << "F:" << res.tamperFlags;
                res.proofHex = ComputeSha256String(acc.str());
                res.executedOk = true;
                return;
            }
            default:
                return;
        }
    }
}

// --- Layer 3 (Control-Flow-Flattened State-Machine VM with Fake Dead-State Decoys) ---
void ExecuteLayer3CffStateVm(const std::vector<uint8_t>& code, uint64_t l3Key, uint64_t pathDigest, const VmExecContext& ctx, VmExecResult& res, std::ostringstream& mutSig) {
    res.layersExecuted = (std::max)(res.layersExecuted, 4);
    if (code.size() < 6) return;
    uint8_t entryState = code[0];
    uint8_t exitState  = code[1];
    uint8_t blockCount = code[2];
    uint8_t deadCount  = code[3];
    res.cffDeadStates  = deadCount;
    size_t ip = 4;
    if (ip + static_cast<size_t>(blockCount) * 7u + 2u > code.size()) return;

    struct CffBlock {
        uint8_t  stateId;
        uint8_t  opKind;
        uint32_t imm32;
        uint8_t  nextMasked;
    };
    std::vector<CffBlock> blocks(blockCount);
    for (uint8_t i = 0; i < blockCount; ++i) {
        blocks[i].stateId    = code[ip++];
        blocks[i].opKind     = code[ip++];
        blocks[i].imm32      = ReadU32LE(code, ip); ip += 4;
        blocks[i].nextMasked = code[ip++];
    }
    uint16_t l4BlobLen = ReadU16LE(code, ip); ip += 2;
    if (ip + l4BlobLen > code.size()) return;

    uint64_t accL4Key = l3Key;
    uint8_t cur = entryState;
    for (int step = 0; step < 64 && cur != exitState; ++step) {
        const CffBlock* found = nullptr;
        for (const auto& b : blocks) {
            if (b.stateId == cur) { found = &b; break; }
        }
        if (!found) break;
        res.l3OpcodesRun++;
        if (found->opKind == 0)      accL4Key = MbaAdd(accL4Key, found->imm32);
        else if (found->opKind == 1) accL4Key = MbaXor(accL4Key, found->imm32);
        else if (found->opKind == 2) accL4Key = MbaSub(accL4Key, found->imm32);
        else                         accL4Key = MbaXor(RotL64(accL4Key, (found->imm32 % 29u) + 3u), found->imm32);
        pathDigest = MbaAdd(RotL64(pathDigest, 5), (static_cast<uint64_t>(cur) << 24) ^ accL4Key);
        cur = found->nextMasked ^ static_cast<uint8_t>(accL4Key & 0xFFu);
    }

    if (cur == exitState) {
        std::vector<uint8_t> l4Enc(code.begin() + ip, code.begin() + ip + l4BlobLen);
        auto l4Plain = StreamXorBytes(l4Enc, accL4Key);
        std::string ordTag;
        ExecuteLayer4CheckVm(l4Plain, accL4Key, pathDigest, ctx, res, ordTag);
        mutSig << ",L3cff=" << res.l3OpcodesRun << "+" << static_cast<int>(deadCount) << "dead,L4ord=" << ordTag;
        if (!l4Plain.empty()) SecureZeroMemory(l4Plain.data(), l4Plain.size());
    }
    if (!blocks.empty()) SecureZeroMemory(blocks.data(), blocks.size() * sizeof(CffBlock));
}

// --- Layer 2 (Dynamic Polymorphic 8-Register + MBA VM) ---
void ExecuteLayer2RegMbaVm(const std::vector<uint8_t>& code, uint64_t l2Key, uint64_t pathDigest, const VmExecContext& ctx, VmExecResult& res, std::ostringstream& mutSig) {
    res.layersExecuted = (std::max)(res.layersExecuted, 3);
    auto tbl = BuildDynamicOpcodeTable(l2Key ^ 0x5555666677778888ULL, static_cast<uint8_t>(L2Sem::Count));
    uint64_t roll = l2Key ^ 0xDEADBEEF87654321ULL;

    mutSig << ",L2op=0x" << std::hex << static_cast<int>(tbl.semToWire[static_cast<uint8_t>(L2Sem::MbaAddReg)]) << std::dec;

    std::array<uint64_t, 8> regs{};
    size_t ip = 0;

    while (ip < code.size()) {
        uint8_t mask = static_cast<uint8_t>((roll >> 40) & 0xFFu);
        uint8_t wire = code[ip++] ^ mask;
        AdvanceRollingByte(roll, wire);
        uint8_t sem = tbl.wireToSem[wire];
        if (sem == 0xFFu) break;
        res.l2OpcodesRun++;

        switch (static_cast<L2Sem>(sem)) {
            case L2Sem::LoadNonce: {
                if (ip >= code.size()) goto done_l2;
                uint8_t dst = code[ip++] & 7u;
                regs[dst] = l2Key;
                break;
            }
            case L2Sem::LoadImm32: {
                if (ip + 5 > code.size()) goto done_l2;
                uint8_t dst = code[ip++] & 7u;
                regs[dst] = ReadU32LE(code, ip);
                ip += 4;
                break;
            }
            case L2Sem::Mov: {
                if (ip + 2 > code.size()) goto done_l2;
                uint8_t dst = code[ip++] & 7u;
                uint8_t src = code[ip++] & 7u;
                regs[dst] = regs[src];
                break;
            }
            case L2Sem::MbaAddReg: {
                if (ip + 2 > code.size()) goto done_l2;
                uint8_t dst = code[ip++] & 7u;
                uint8_t src = code[ip++] & 7u;
                regs[dst] = MbaAdd(regs[dst], regs[src]);
                break;
            }
            case L2Sem::MbaXorReg: {
                if (ip + 2 > code.size()) goto done_l2;
                uint8_t dst = code[ip++] & 7u;
                uint8_t src = code[ip++] & 7u;
                regs[dst] = MbaXor(regs[dst], regs[src]);
                break;
            }
            case L2Sem::MbaSubReg: {
                if (ip + 2 > code.size()) goto done_l2;
                uint8_t dst = code[ip++] & 7u;
                uint8_t src = code[ip++] & 7u;
                regs[dst] = MbaSub(regs[dst], regs[src]);
                break;
            }
            case L2Sem::RotLReg: {
                if (ip + 2 > code.size()) goto done_l2;
                uint8_t dst = code[ip++] & 7u;
                uint8_t rot = code[ip++];
                regs[dst] = RotL64(regs[dst], rot);
                break;
            }
            case L2Sem::OpaqueSalt: {
                if (ip + 2 > code.size()) goto done_l2;
                uint8_t dst = code[ip++] & 7u;
                uint8_t src = code[ip++] & 7u;
                uint64_t x = regs[src];
                uint64_t invariantZero = (x * (x + 1ULL)) & 1ULL;
                regs[dst] = MbaXor(regs[dst], invariantZero);
                break;
            }
            case L2Sem::JunkMix: {
                if (ip + 5 > code.size()) goto done_l2;
                uint8_t dst = code[ip++] & 7u;
                uint32_t val = ReadU32LE(code, ip);
                ip += 4;
                regs[dst] = RotL64(MbaXor(regs[dst], val), 7);
                break;
            }
            case L2Sem::DecodeL3: {
                if (ip + 3 > code.size()) goto done_l2;
                uint8_t keyReg = code[ip++] & 7u;
                uint16_t blobLen = ReadU16LE(code, ip);
                ip += 2;
                if (ip + blobLen > code.size()) goto done_l2;

                uint64_t l3Key = regs[keyReg];
                uint64_t nextPd = MbaXor(RotL64(pathDigest, 13), l3Key);
                std::vector<uint8_t> l3Enc(code.begin() + ip, code.begin() + ip + blobLen);
                ip += blobLen;

                auto l3Plain = StreamXorBytes(l3Enc, l3Key);
                ExecuteLayer3CffStateVm(l3Plain, l3Key, nextPd, ctx, res, mutSig);
                mutSig << ",KeyR=" << static_cast<int>(keyReg);
                if (!l3Plain.empty()) SecureZeroMemory(l3Plain.data(), l3Plain.size());
                break;
            }
            case L2Sem::Halt:
                goto done_l2;
            default:
                goto done_l2;
        }
    }
done_l2:
    SecureZeroMemory(regs.data(), sizeof(regs));
}

// --- Layer 1 (Dynamic Polymorphic Stack MBA VM) ---
void ExecuteLayer1StackVm(const std::vector<uint8_t>& code, uint64_t l1Key, uint64_t pathDigest, const VmExecContext& ctx, VmExecResult& res, std::ostringstream& mutSig) {
    res.layersExecuted = (std::max)(res.layersExecuted, 2);
    auto tbl = BuildDynamicOpcodeTable(l1Key ^ 0x1111222233334444ULL, static_cast<uint8_t>(L1Sem::Count));
    uint64_t roll = l1Key ^ 0xCAFEBABE12345678ULL;

    mutSig << ",L1op=0x" << std::hex << static_cast<int>(tbl.semToWire[static_cast<uint8_t>(L1Sem::PushNonce)]) << std::dec;

    std::array<uint64_t, 64> stk{};
    int sp = 0;
    size_t ip = 0;

    auto push = [&](uint64_t v) { if (sp < 64) stk[sp++] = v; };
    auto pop  = [&]() -> uint64_t { return (sp > 0) ? stk[--sp] : 0ULL; };

    while (ip < code.size()) {
        uint8_t mask = static_cast<uint8_t>((roll >> 40) & 0xFFu);
        uint8_t wire = code[ip++] ^ mask;
        AdvanceRollingByte(roll, wire);
        uint8_t sem = tbl.wireToSem[wire];
        if (sem == 0xFFu) break;
        res.l1OpcodesRun++;

        switch (static_cast<L1Sem>(sem)) {
            case L1Sem::PushNonce:
                push(l1Key);
                break;
            case L1Sem::PushImm32: {
                if (ip + 4 > code.size()) goto done_l1;
                push(ReadU32LE(code, ip));
                ip += 4;
                break;
            }
            case L1Sem::Dup: {
                uint64_t v = pop(); push(v); push(v);
                break;
            }
            case L1Sem::Swap: {
                uint64_t a = pop(); uint64_t b = pop(); push(a); push(b);
                break;
            }
            case L1Sem::Drop: {
                (void)pop();
                break;
            }
            case L1Sem::MbaAdd: {
                uint64_t b = pop(); uint64_t a = pop(); push(MbaAdd(a, b));
                break;
            }
            case L1Sem::MbaXor: {
                uint64_t b = pop(); uint64_t a = pop(); push(MbaXor(a, b));
                break;
            }
            case L1Sem::MbaSub: {
                uint64_t b = pop(); uint64_t a = pop(); push(MbaSub(a, b));
                break;
            }
            case L1Sem::RotL: {
                if (ip >= code.size()) goto done_l1;
                uint8_t r = code[ip++];
                push(RotL64(pop(), r));
                break;
            }
            case L1Sem::DecodeL2: {
                if (ip + 2 > code.size()) goto done_l1;
                uint16_t blobLen = ReadU16LE(code, ip);
                ip += 2;
                if (ip + blobLen > code.size()) goto done_l1;

                uint64_t l2Key = pop();
                uint64_t nextPd = MbaAdd(RotL64(pathDigest, 7), l2Key);
                std::vector<uint8_t> l2Enc(code.begin() + ip, code.begin() + ip + blobLen);
                ip += blobLen;

                auto l2Plain = StreamXorBytes(l2Enc, l2Key);
                ExecuteLayer2RegMbaVm(l2Plain, l2Key, nextPd, ctx, res, mutSig);
                if (!l2Plain.empty()) SecureZeroMemory(l2Plain.data(), l2Plain.size());
                break;
            }
            case L1Sem::Halt:
                goto done_l1;
            default:
                goto done_l1;
        }
    }
done_l1:
    SecureZeroMemory(stk.data(), sizeof(stk));
}

// --- Layer 0 (Feistel / Dynamic S-Box Operand-Masked Dispatch VM) ---
void ExecuteLayer0FeistelVm(const std::vector<uint8_t>& code, const VmExecContext& ctx, VmExecResult& res) {
    res.layersExecuted = (std::max)(res.layersExecuted, 1);
    auto tbl  = BuildDynamicOpcodeTable(ctx.sessionNonce ^ 0x0A1B2C3D4E5F6071ULL, static_cast<uint8_t>(L0Sem::Count));
    auto sbox = BuildDynamicSbox(ctx.sessionNonce ^ 0xF0E1D2C3B4A59687ULL);
    uint64_t roll = ctx.sessionNonce ^ 0xFACEB00C11223344ULL;
    uint64_t pathDigest = ctx.sessionNonce ^ 0x7172737475767778ULL;

    std::ostringstream mutSig;
    mutSig << "L0sb=0x" << std::hex << static_cast<int>(sbox[0]) << std::dec;

    size_t ip = 0;
    auto readByte = [&]() -> uint8_t {
        if (ip >= code.size()) return 0;
        uint8_t mask = static_cast<uint8_t>((roll >> 40) & 0xFFu);
        uint8_t raw  = code[ip++] ^ mask;
        AdvanceRollingByte(roll, raw);
        return raw;
    };
    auto readU32 = [&]() -> uint32_t {
        uint32_t b0 = readByte();
        uint32_t b1 = readByte();
        uint32_t b2 = readByte();
        uint32_t b3 = readByte();
        return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24);
    };

    uint32_t lo = 0, hi = 0, decoy = 0;
    while (ip < code.size()) {
        uint8_t wire = readByte();
        uint8_t sem  = tbl.wireToSem[wire];
        if (sem == 0xFFu) break;
        res.l0OpcodesRun++;

        switch (static_cast<L0Sem>(sem)) {
            case L0Sem::InitHalves:
                lo = static_cast<uint32_t>(ctx.sessionNonce & 0xFFFFFFFFu);
                hi = static_cast<uint32_t>(ctx.sessionNonce >> 32);
                break;
            case L0Sem::FeistelRound: {
                if (ip + 5 > code.size()) goto done_l0;
                uint32_t rk = readU32();
                uint8_t rot = readByte();
                uint32_t f = ApplySbox32(RotL32(lo ^ rk, rot), sbox);
                uint32_t nextLo = hi ^ f;
                hi = lo;
                lo = nextLo;
                break;
            }
            case L0Sem::SboxSubLo:
                lo = ApplySbox32(lo, sbox);
                break;
            case L0Sem::SwapHalves:
                std::swap(lo, hi);
                break;
            case L0Sem::DeadDecoy: {
                if (ip + 4 > code.size()) goto done_l0;
                decoy ^= ApplySbox32(readU32(), sbox);
                break;
            }
            case L0Sem::DecodeL1: {
                if (ip + 2 > code.size()) goto done_l0;
                uint16_t blobLen = static_cast<uint16_t>(readByte()) | (static_cast<uint16_t>(readByte()) << 8);
                if (ip + blobLen > code.size()) goto done_l0;

                uint64_t l1Key = (static_cast<uint64_t>(hi) << 32) | static_cast<uint64_t>(lo);
                uint64_t nextPd = MbaXor(RotL64(pathDigest, 11), l1Key);
                std::vector<uint8_t> l1Enc(code.begin() + ip, code.begin() + ip + blobLen);
                ip += blobLen;

                auto l1Plain = StreamXorBytes(l1Enc, l1Key);
                ExecuteLayer1StackVm(l1Plain, l1Key, nextPd, ctx, res, mutSig);
                if (!l1Plain.empty()) SecureZeroMemory(l1Plain.data(), l1Plain.size());
                break;
            }
            case L0Sem::Halt:
                goto done_l0;
            default:
                goto done_l0;
        }
    }
done_l0:
    res.mutationSignature = mutSig.str();
    volatile uint32_t sink = decoy; (void)sink;
    lo = 0; hi = 0;
    SecureZeroMemory(sbox.data(), sbox.size());
}

} // namespace

std::string ComputeSha256String(const std::string& data) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0))) return {};
    DWORD objSz = 0, dummy = 0;
    BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objSz), sizeof(DWORD), &dummy, 0);
    std::vector<BYTE> obj(objSz);
    if (!BCRYPT_SUCCESS(BCryptCreateHash(hAlg, &hHash, obj.data(), objSz, nullptr, 0, 0))) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return {};
    }
    BCryptHashData(hHash, reinterpret_cast<PUCHAR>(const_cast<char*>(data.data())), static_cast<ULONG>(data.size()), 0);
    BYTE digest[32]{};
    BCryptFinishHash(hHash, digest, 32, 0);
    BCryptDestroyHash(hHash);
    BCryptCloseAlgorithmProvider(hAlg, 0);

    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (BYTE b : digest) oss << std::setw(2) << static_cast<unsigned int>(b);
    return oss.str();
}

std::string BytesToHexLower(const std::vector<uint8_t>& b) {
    return VmBytesToHex(b);
}

std::vector<uint8_t> HexToBytes(const std::string& hex) {
    std::vector<uint8_t> out;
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
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

std::vector<uint8_t> BuildSessionVmBytecode(uint64_t sessionNonce, uint32_t rotationMask) {
    return BuildNested3LayerVmCapsule(sessionNonce, rotationMask);
}

SelfDefenseReport RunSelfDefenseAudit() {
    SelfDefenseReport rep;

    const BYTE* textPtr = nullptr;
    size_t textSz = 0;
    if (GetSelfTextSection(textPtr, textSz)) {
        rep.textCrc32 = ComputeCrc32(textPtr, textSz);
        if (!g_baselineTextSet) {
            g_baselineTextCrc = rep.textCrc32;
            g_baselineTextSet = true;
        } else if (rep.textCrc32 != g_baselineTextCrc) {
            rep.textCrcOk = false;
        }
        size_t sliceLen = (std::min<size_t>)(textSz, 1024);
        rep.selfSha256Slice = ComputeSha256String(std::string(reinterpret_cast<const char*>(textPtr), sliceLen));
    }

    const BYTE* peb = reinterpret_cast<const BYTE*>(__readgsqword(0x60));
    if (peb) {
        rep.pebDebugged = (peb[2] != 0);
        uint32_t ntGlobalFlag = *reinterpret_cast<const uint32_t*>(peb + 0xBC);
        rep.pebNtGlobalDebug = ((ntGlobalFlag & 0x70u) != 0);
    }

    uint32_t ssnQueryProc = 0xFFFFFFFFu;
    if (ResolveCleanNtdllSsn("NtQueryInformationProcess", ssnQueryProc)) {
        rep.directSyscallsUsed = true;
        ULONG_PTR debugPort = 0;
        ULONG retLen = 0;
        int32_t st1 = KrySyscall5(
            ssnQueryProc,
            reinterpret_cast<uint64_t>(GetCurrentProcess()),
            7,
            reinterpret_cast<uint64_t>(&debugPort),
            sizeof(debugPort),
            reinterpret_cast<uint64_t>(&retLen));
        if (st1 == KRY_NT_SUCCESS && debugPort != 0) rep.directDebugPort = true;

        ULONG noDebugInherit = 1;
        int32_t st2 = KrySyscall5(
            ssnQueryProc,
            reinterpret_cast<uint64_t>(GetCurrentProcess()),
            31,
            reinterpret_cast<uint64_t>(&noDebugInherit),
            sizeof(noDebugInherit),
            reinterpret_cast<uint64_t>(&retLen));
        if (st2 == KRY_NT_SUCCESS && noDebugInherit == 0) rep.directDebugFlags = true;

        ULONG_PTR dbgObj = 0;
        int32_t st3 = KrySyscall5(
            ssnQueryProc,
            reinterpret_cast<uint64_t>(GetCurrentProcess()),
            30, // ProcessDebugObjectHandle
            reinterpret_cast<uint64_t>(&dbgObj),
            sizeof(dbgObj),
            reinterpret_cast<uint64_t>(&retLen));
        if (st3 == KRY_NT_SUCCESS && dbgObj != 0) {
            rep.directDebugObject = true;
            CloseHandle(reinterpret_cast<HANDLE>(dbgObj));
        }

        struct KryInstrCbInfo { ULONG Version; ULONG Reserved; PVOID Callback; };
        KryInstrCbInfo ic{};
        int32_t st4 = KrySyscall5(
            ssnQueryProc,
            reinterpret_cast<uint64_t>(GetCurrentProcess()),
            40, // ProcessInstrumentationCallback
            reinterpret_cast<uint64_t>(&ic),
            sizeof(ic),
            reinterpret_cast<uint64_t>(&retLen));
        if (st4 == KRY_NT_SUCCESS && ic.Callback != nullptr) {
            rep.instrumentationCallback = true;
        }
    }

    // Hardware debug registers DR0..DR3 check (catches zero-byte-patch syscall/Nt* traps!)
    CONTEXT tctx{};
    tctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (GetThreadContext(GetCurrentThread(), &tctx)) {
        if (tctx.Dr0 != 0 || tctx.Dr1 != 0 || tctx.Dr2 != 0 || tctx.Dr3 != 0) {
            rep.hwBreakpoints = true;
        }
    }

    return rep;
}

int AuditForeignVmHandlesDirectSyscall(
    uint32_t targetPid,
    std::vector<std::string>& outHighRiskHolders,
    std::vector<std::string>* outScrutinyHolders,
    int* outAllowlistedCount) {

    outHighRiskHolders.clear();
    if (outScrutinyHolders) outScrutinyHolders->clear();
    if (outAllowlistedCount) *outAllowlistedCount = 0;
    if (targetPid == 0) targetPid = GetCurrentProcessId();

    uint32_t ssnQuerySys = 0xFFFFFFFFu;
    if (!ResolveCleanNtdllSsn("NtQuerySystemInformation", ssnQuerySys)) return 0;

    HANDLE hProbe = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, targetPid);
    if (!hProbe) return 0;

    ULONG bufSize = 1024 * 1024;
    std::vector<BYTE> buf(bufSize);
    int32_t st = KRY_STATUS_INFO_LEN_MISMATCH;

    for (int attempt = 0; attempt < 8; ++attempt) {
        ULONG needed = 0;
        st = KrySyscall4(
            ssnQuerySys,
            64,
            reinterpret_cast<uint64_t>(buf.data()),
            bufSize,
            reinterpret_cast<uint64_t>(&needed));
        if (st == KRY_NT_SUCCESS) break;
        if (st != KRY_STATUS_INFO_LEN_MISMATCH) break;
        bufSize = (std::max)(bufSize * 2, needed + 64 * 1024);
        if (bufSize > 64 * 1024 * 1024) break;
        buf.resize(bufSize);
    }

    if (st != KRY_NT_SUCCESS) {
        CloseHandle(hProbe);
        return 0;
    }

    const auto* info = reinterpret_cast<const SYSTEM_HANDLE_INFO_EX_VM*>(buf.data());
    const ULONG_PTR selfPid = GetCurrentProcessId();
    const ULONG_PTR probeVal = reinterpret_cast<ULONG_PTR>(hProbe);
    PVOID targetEprocess = nullptr;
    USHORT processTypeIdx = 0;
    bool foundProbeRow = false;

    for (ULONG_PTR i = 0; i < info->NumberOfHandles; ++i) {
        if (info->Handles[i].UniqueProcessId == selfPid && info->Handles[i].HandleValue == probeVal) {
            targetEprocess = info->Handles[i].Object;
            processTypeIdx = info->Handles[i].ObjectTypeIndex;
            foundProbeRow = true;
            break;
        }
    }
    CloseHandle(hProbe);
    if (!foundProbeRow) return 0;

    std::unordered_map<ULONG_PTR, std::string> pidNames;
    ULONG_PTR selfParentPid = 0;
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(hSnap, &pe)) {
            do {
                pidNames[pe.th32ProcessID] = WideToUtf8(pe.szExeFile);
                if (pe.th32ProcessID == selfPid) selfParentPid = pe.th32ParentProcessID;
            } while (Process32NextW(hSnap, &pe));
        }
        CloseHandle(hSnap);
    }

    auto isSystemHost = [](const std::string& n) {
        std::string l = ToLowerAscii(n);
        return l == "system" || l == "csrss.exe" || l == "lsass.exe" || l == "services.exe" ||
               l == "svchost.exe" || l == "smss.exe" || l == "conhost.exe" || l == "msmpeng.exe" ||
               l == "kry_agent.exe" || l == "kry_gameclient.exe";
    };

    auto isTrustedReadOnlyVendor = [](const std::string& signer, const std::string& procName) {
        std::string ls = ToLowerAscii(signer);
        std::string lp = ToLowerAscii(procName);
        if (lp == "powershell.exe" || lp == "pwsh.exe" || lp == "cmd.exe" || lp == "python.exe") return false;
        return ls.find("microsoft") != std::string::npos ||
               ls.find("windows") != std::string::npos ||
               ls.find("nvidia") != std::string::npos ||
               ls.find("amd") != std::string::npos ||
               ls.find("valve") != std::string::npos ||
               ls.find("kaspersky") != std::string::npos ||
               ls.find("eset") != std::string::npos ||
               ls.find("bitdefender") != std::string::npos ||
               ls.find("crowdstrike") != std::string::npos;
    };

    struct PidSigInfo {
        bool opened = false;
        bool sigChecked = false;
        bool signedOk = false;
        std::string signer;
        HANDLE hDupProc = nullptr;
    };
    std::unordered_map<ULONG_PTR, PidSigInfo> pidCache;
    int highRisk = 0;

    for (ULONG_PTR i = 0; i < info->NumberOfHandles; ++i) {
        const auto& h = info->Handles[i];
        if (h.UniqueProcessId == selfPid || h.UniqueProcessId == targetPid) continue;
        // When monitoring self without GameClient, ignore own direct launcher parent handle
        if (targetPid == selfPid && selfParentPid != 0 && h.UniqueProcessId == selfParentPid) continue;
        if (h.ObjectTypeIndex != processTypeIdx) continue;

        bool hasRead  = (h.GrantedAccess & PROCESS_VM_READ) != 0;
        bool hasWrite = (h.GrantedAccess & (PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD)) != 0;
        if (!hasRead && !hasWrite) continue;

        std::string procName = pidNames.count(h.UniqueProcessId) ? pidNames[h.UniqueProcessId] : ("PID_" + std::to_string(h.UniqueProcessId));
        if (isSystemHost(procName)) continue;

        auto& entry = pidCache[h.UniqueProcessId];
        if (!entry.opened) {
            entry.opened = true;
            entry.hDupProc = OpenProcess(PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, static_cast<DWORD>(h.UniqueProcessId));
        }

        bool pointsToTarget = false;
        if (targetEprocess != nullptr && h.Object != nullptr) {
            pointsToTarget = (h.Object == targetEprocess);
        } else if (entry.hDupProc) {
            HANDLE hDup = nullptr;
            if (DuplicateHandle(entry.hDupProc, reinterpret_cast<HANDLE>(h.HandleValue),
                                GetCurrentProcess(), &hDup, PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0)) {
                if (GetProcessId(hDup) == targetPid) pointsToTarget = true;
                CloseHandle(hDup);
            }
        }
        if (!pointsToTarget) continue;

        // Only verify Authenticode signature AFTER confirming handle actually targets our game process (~25ms fast!)
        if (!entry.sigChecked && entry.hDupProc) {
            entry.sigChecked = true;
            wchar_t imgBuf[MAX_PATH]{};
            DWORD len = MAX_PATH;
            if (QueryFullProcessImageNameW(entry.hDupProc, 0, imgBuf, &len) && len > 0) {
                bool cat = false;
                entry.signedOk = VerifyBinarySignature(std::wstring(imgBuf, len), entry.signer, cat);
            }
        }

        std::ostringstream desc;
        desc << procName << "(PID=" << h.UniqueProcessId << ",Access=0x" << std::hex << h.GrantedAccess
             << ",Signed=" << (entry.signedOk ? "YES" : "NO") << ")";

        // Risk classification (reduces false bans on AV / Sysinternals / overlays):
        //   1. Trusted signed AV/OS/GPU holding READ-ONLY -> Allowlisted
        //   2. Non-allowlisted signed tool holding READ-ONLY -> Scrutiny (Trust penalty, not instant ban)
        //   3. Unsigned VM_READ/WRITE OR ANY non-OS process holding VM_WRITE/VM_OP/CREATE_THREAD -> High-Risk Breach
        if (!hasWrite && entry.signedOk && isTrustedReadOnlyVendor(entry.signer, procName)) {
            if (outAllowlistedCount) (*outAllowlistedCount)++;
        } else if (!hasWrite && entry.signedOk) {
            if (outScrutinyHolders) outScrutinyHolders->push_back(desc.str());
        } else {
            highRisk++;
            outHighRiskHolders.push_back(desc.str());
        }
    }

    for (auto& kv : pidCache) {
        if (kv.second.hDupProc) CloseHandle(kv.second.hDupProc);
    }
    return highRisk;
}

VmExecResult ExecuteEphemeralVm(const std::vector<uint8_t>& encryptedCapsule, const VmExecContext& ctx) {
    VmExecResult res;
    LARGE_INTEGER freq{}, t0{}, t1{};
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);

    auto l0Plain = StreamXorBytes(encryptedCapsule, ctx.sessionNonce ^ 0xD6E8FEB86659FD93ULL);
    ExecuteLayer0FeistelVm(l0Plain, ctx, res);
    if (!l0Plain.empty()) SecureZeroMemory(l0Plain.data(), l0Plain.size());

    QueryPerformanceCounter(&t1);
    if (freq.QuadPart > 0) {
        res.execMicros = static_cast<double>(t1.QuadPart - t0.QuadPart) * 1000000.0 / static_cast<double>(freq.QuadPart);
    }
    res.opcodesRun = res.l0OpcodesRun + res.l1OpcodesRun + res.l2OpcodesRun + res.l3OpcodesRun + res.l4OpcodesRun;
    return res;
}

} // namespace kry
