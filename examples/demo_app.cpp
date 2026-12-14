/*
 * KRY Identity Shield 1.0 - Drop-In C ABI Integration Example
 * -----------------------------------------------------------
 * Shows how any game (alongside Free EAC/BattlEye) or B2B desktop SaaS
 * (free-trial / AI-credits anti-abuse) integrates KRY_AntiSpoof.dll in < 40 lines.
 */

#include "../include/kry_antispoof_sdk.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>

int main(int argc, char** argv) {
    KryAsConfig cfg{};
    cfg.preset = KRY_AS_COMPETITIVE;
    cfg.requireUserConsent = 1;
    cfg.tracerSandboxDir = nullptr;
    KryAsInit(&cfg);

    printf("=================================================================\n");
    printf("  KRY_DemoApp - Integrating KRY_AntiSpoof.dll (Pure Ring-3 SDK)\n");
    printf("=================================================================\n");

    KryAsAuditSummary sum{};
    if (!KryAsCollectAudit(&sum)) {
        printf("[ERR] Local hardware audit failed.\n");
        return 1;
    }

    char jsonBuf[1024]{};
    KryAsFormatAuditJson(&sum, jsonBuf, sizeof(jsonBuf));
    printf("[SDK] Local Hardware Audit JSON:\n  %s\n", jsonBuf);
    printf("[SDK] TrustScore=%d/100 | Spoofer=%s | HV_VM_Risk=%d | DeviceTokens=%d | DRAM_Row=%.1fns | NVMe4K=%.1fus\n",
           sum.trustScore, sum.spooferDetected ? "YES" : "NO", sum.hypervisorOrVmRisk,
           sum.deviceLedgerTokenCount, sum.dramRowMissNs, sum.nvme4kP50Us);

    // Optional live Zero-Trust server check if --verify-server <port> <account> is passed
    if (argc >= 4 && std::strcmp(argv[1], "--verify-server") == 0) {
        int port = std::atoi(argv[2]);
        const char* acc = argv[3];
        KryAsServerVerdict v{};
        KryAsVerifyWithServer("127.0.0.1", port, acc, 1, 3, &v);
        printf("[SDK] Server Attestation Verdict: decision=%d exit=%d trust=%d summary=%s\n",
               static_cast<int>(v.decision), v.exitCode, v.trustScore, v.summary);
        return (v.decision == KRY_DECISION_ALLOW || v.decision == KRY_DECISION_SHADOW_WATCH) ? 0 : 2;
    }

    return 0;
}
