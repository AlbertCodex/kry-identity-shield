# KRY Identity Shield 1.0 — Integration SDK

Drop-in **Pure User-Mode (Ring-3)** Hardware Identity, Anti-Spoofing, Dual-Passport, and Anti-Abuse SDK for Windows x64. Zero kernel driver, zero admin privileges, zero BSOD risk, and zero raw PII transmission.

## Supported Integration Targets

| Target | Files | Best For |
|---|---|---|
| **C ABI (Native)** | `include/kry_antispoof_sdk.h` + `KRY_AntiSpoof.dll` / `.lib` | Unreal Engine, custom C/C++ engines, Rust/Go FFI |
| **C++17/20 RAII** | `sdk/include/kry_identity_shield.hpp` + `sdk/CMakeLists.txt` | Native game launchers, Anti-Cheat companions (EAC / BattlEye) |
| **C# / .NET / Unity** | `sdk/csharp/KryIdentityShield.cs` | Unity games (`Assets/Plugins/x86_64/`), WPF/WinUI B2B SaaS apps |
| **Python + B2B REST** | `sdk/python/kry_identity_shield.py` | B2B AI/SaaS desktop launchers, promo-abuse backends, QA automation |

## Recommended Rollout: Shadow-Observe Pilot -> Enforcement

1. **Week 1 — Shadow-Observe Dry-Run (`shadowObserveOnly = 1`)**:
   - The client collects full Ring-3 telemetry and verifies against `KRY_IdentityServer`, logging verdicts and machine/human dossiers.
   - The SDK **always returns `KRY_DECISION_ALLOW`** to the host game/application — **0% player friction** while you audit live false-positive rates on your real user base.
2. **Week 2 — Soft Gates Only (`NO BAN`)**:
   - Enable `GATE_EXIT_VM`, `GATE_EXIT_CLOUD_PC`, and `GATE_DISABLE_SPOOFER` (every soft gate emits a signed JSON appeal receipt `KRYINC-*` without issuing a ban).
3. **Week 3 — Full Enforcement + Companion Ban Link**:
   - Enable `BLOCK_REID_OR_BAN` for confirmed hardware re-identification evasion, post-ban tracer recovery, and cryptographic attestation forgery.

## Quickstart: C++20 (CMake)

```cmake
add_subdirectory(sdk)
target_link_libraries(MyGameClient PRIVATE KRY::IdentityShield)
```

```cpp
#include "kry_identity_shield.hpp"

// Dry-run pilot mode:
kry::shield::Client shield(kry::shield::Config::ShadowPilot("MY_STUDIO_SECRET"));
auto audit = shield.collectLocalAudit();
auto verdict = shield.verifyWithServer("127.0.0.1", 47777, "Player_12345");
```

## Quickstart: Unity / C# (EAC Companion)

```csharp
using Kry.IdentityShield;

bool canQueue = AntiCheatCompanionGate.RunPreMatchGate(
    serverHost: "127.0.0.1",
    serverPort: 47777,
    accountId: "Player_12345",
    tenantSalt: "MY_STUDIO_SECRET",
    shadowObserveOnly: true, // Flip to false after pilot validation
    out string uiMessage,
    out ServerVerdict verdict);
```

## Quickstart: Python B2B Client + REST Gateway

```python
from kry_identity_shield import ShieldClient, ShieldGatewayClient

shield = ShieldClient(shadow_observe_only=True, tenant_salt="MY_SAAS_TENANT")
audit = shield.collect_audit()
verdict = shield.verify_with_server("127.0.0.1", 47777, "user_991")

gateway = ShieldGatewayClient("http://127.0.0.1:8080", api_key="KRY_B2B_API_KEY_2026")
dossiers = gateway.list_dossiers()
```

## Verdict Semantics

| Decision | Code | Action |
|---|---|---|
| `ALLOW` | `0` | Clean bare-metal host, allow entry |
| `SHADOW_WATCH` | `1` | Soft anomaly / behavioral echo — allow entry, monitor silently, **never auto-ban** |
| `GATE_REMEDIATE` | `2` | Ask user to unload vulnerable driver or resolve compliance check (`NO BAN`) |
| `GATE_DISABLE_SPOOFER` | `3` | Proven spoofing with no prior ban link — ask user to disable spoofer (`NO BAN` + appeal receipt) |
| `BLOCK_REID_OR_BAN` | `4` | Confirmed ban evasion, cryptographic forgery, or active fraud ring — block access |
| `GATE_EXIT_VM` | `6` | Guest VM detected (`VMware`/`VirtualBox`/`KVM`/`Hyper-V Guest`) — ask user to exit VM (`NO BAN`) |
| `GATE_EXIT_CLOUD_PC` | `7` | Cloud PC / RDP streaming farm detected — ask user to launch locally (`NO BAN`) |
