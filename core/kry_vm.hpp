#pragma once
#include "kry_vm_codec.hpp"
#include <array>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace kry {

struct SelfDefenseReport {
    bool        textCrcOk          = true;
    uint32_t    textCrc32          = 0;
    int         int3Breakpoints    = 0;
    bool        pebDebugged        = false;
    bool        pebNtGlobalDebug   = false;
    bool        directDebugPort    = false;
    bool        directDebugFlags   = false;
    bool        directDebugObject  = false;
    bool        hwBreakpoints      = false;
    bool        instrumentationCallback = false;
    bool        directSyscallsUsed = false;
    std::string selfSha256Slice;
};

struct VmExecContext {
    uint64_t    sessionNonce = 0;
    uint32_t    targetGamePid = 0;
    uint32_t    tpmResetCount = 0;
    std::string tpmEkAnchor;
    std::string gamePipeToken;
    std::array<std::string, 6> rotatedVectorValues; // precomputed fallback
    std::function<std::string(uint8_t)> liveVectorProbe; // optional live re-read callback per beat
};

struct VmExecResult {
    bool        executedOk          = false;
    int         layersExecuted      = 0; // 5 for full L0(Feistel)->L1(Stack)->L2(Reg)->L3(CFF)->L4(Check)
    int         l0OpcodesRun        = 0;
    int         l1OpcodesRun        = 0;
    int         l2OpcodesRun        = 0;
    int         l3OpcodesRun        = 0;
    int         l4OpcodesRun        = 0;
    int         cffDeadStates       = 0;
    int         opcodesRun          = 0;
    double      execMicros          = 0.0;
    std::string mutationSignature;       // live per-beat L1/L2/L3 polymorphic fingerprint
    uint32_t    tamperFlags         = 0; // bit0=textTamper, bit1=debugger, bit2=ntdllHook, bit3=foreignHandle
    int         foreignVmHandles    = 0; // High-risk: unsigned VM_READ or any non-OS VM_WRITE/CREATE_THREAD
    int         allowlistedHandles  = 0; // Signed AV/OS/known-vendor read-only handles
    int         scrutinyHandles     = 0; // Signed non-allowlisted read-only handles (trust penalty, not instant ban)
    std::vector<std::string> foreignHandleHolders;
    std::vector<std::string> scrutinyHandleHolders;
    SelfDefenseReport selfDef;
    std::string proofHex;
};

std::vector<uint8_t> BuildSessionVmBytecode(uint64_t sessionNonce, uint32_t rotationMask);

std::string BytesToHexLower(const std::vector<uint8_t>& b);
std::vector<uint8_t> HexToBytes(const std::string& hex);
std::string ComputeSha256String(const std::string& data);

SelfDefenseReport RunSelfDefenseAudit();

// Executes a 3-Layer Nested Virtualized Capsule (L1 Stack -> L2 Reg+MBA -> L3 Check VM),
// scrubbing each decrypted inner layer via SecureZeroMemory immediately after return.
VmExecResult ExecuteEphemeralVm(const std::vector<uint8_t>& encryptedCapsule, const VmExecContext& ctx);

int AuditForeignVmHandlesDirectSyscall(
    uint32_t targetPid,
    std::vector<std::string>& outHighRiskHolders,
    std::vector<std::string>* outScrutinyHolders = nullptr,
    int* outAllowlistedCount = nullptr);

} // namespace kry
