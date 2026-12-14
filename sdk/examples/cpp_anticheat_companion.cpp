/*
 * KRY Identity Shield 1.0 — C++20 Anti-Cheat Companion & B2B Integration Example
 * ------------------------------------------------------------------------------
 * Demonstrates:
 *   1) Zero-boilerplate local Ring-3 hardware & Hardware Atlas audit
 *   2) Safe Shadow-Observe dry-run pilot rollout (--shadow-pilot)
 *   3) Production EAC/BattlEye companion gate (--server 127.0.0.1 47777 AccountName)
 */

#include "../include/kry_identity_shield.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <string>

int main(int argc, char** argv) {
    try {
        bool shadowPilot = false;
        std::string host;
        int port = 47777;
        std::string account = "DemoPlayer_01";
        std::string tenantSalt = "STUDIO_TENANT_SALT_1_0";

        for (int i = 1; i < argc; ++i) {
            if (std::strcmp(argv[i], "--shadow-pilot") == 0) {
                shadowPilot = true;
            } else if (std::strcmp(argv[i], "--server") == 0 && i + 3 < argc) {
                host = argv[++i];
                port = std::atoi(argv[++i]);
                account = argv[++i];
            } else if (std::strcmp(argv[i], "--tenant") == 0 && i + 1 < argc) {
                tenantSalt = argv[++i];
            }
        }

        auto cfg = shadowPilot
            ? kry::shield::Config::ShadowPilot(tenantSalt)
            : kry::shield::Config::AntiCheatCompanion(kry::shield::Preset::Competitive, tenantSalt);

        kry::shield::Client shield(cfg);

        std::printf("===================================================================\n");
        std::printf("  KRY Identity Shield v%s — C++20 Anti-Cheat & B2B Companion\n", shield.version().c_str());
        std::printf("  Mode: %s\n", shadowPilot ? "SHADOW-OBSERVE PILOT (0%% Friction)" : "LIVE ENFORCEMENT");
        std::printf("===================================================================\n");

        auto audit = shield.collectLocalAudit();
        std::printf("[SDK] TrustScore=%d/100 | Spoofer=%s | GuestVM=%s (%s) | CloudPC=%s\n",
                    audit.trustScore(),
                    audit.spooferDetected() ? "YES" : "NO",
                    audit.isGuestVm() ? "YES" : "NO",
                    audit.guestVmType().c_str(),
                    audit.isCloudPc() ? "YES" : "NO");
        std::printf("[SDK] HardwareAtlas: BoardOEM=%s | ApiHooks=%d | Contradictions=%d\n",
                    audit.boardOem().c_str(),
                    audit.apiHooksDetected(),
                    audit.atlasContradictions());
        std::printf("[SDK] CompositeHardwareId: %s\n", audit.compositeHardwareId().c_str());

        if (!host.empty()) {
            auto verdict = shield.verifyWithServer(host, port, account, true, 3);
            std::printf("[SDK] Server Verdict: %s (rc=%d, trust=%d) | %s\n",
                        shield.decisionName(verdict.decision).c_str(),
                        verdict.exitCode,
                        verdict.trustScore,
                        verdict.summary.c_str());
            return verdict.isAllowed() ? 0 : 2;
        }
        return 0;
    } catch (const std::exception& ex) {
        std::fprintf(stderr, "[SDK-ERR] %s\n", ex.what());
        return 1;
    }
}
