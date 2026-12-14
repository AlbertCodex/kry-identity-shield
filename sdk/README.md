# KRY Identity Shield 1.0 SDK

User-mode (Ring-3) hardware identity, anti-spoofing, and anti-abuse SDK for Windows x64. No kernel driver, no admin rights, and no raw hardware serials sent over the wire.

## Integration targets

| Target | Files | Use case |
|---|---|---|
| **C ABI** | `include/kry_antispoof_sdk.h` + `KRY_AntiSpoof.dll` / `.lib` | Unreal Engine, custom C/C++ engines, Rust/Go FFI |
| **C++17/20 RAII** | `sdk/include/kry_identity_shield.hpp` + `sdk/CMakeLists.txt` | Native game launchers, EAC/BattlEye companion gates |
| **C# / .NET / Unity** | `sdk/csharp/KryIdentityShield.cs` | Unity (`Assets/Plugins/x86_64/`), WPF/WinUI desktop apps |
| **Python + REST** | `sdk/python/kry_identity_shield.py` | B2B SaaS/AI launchers, promo-abuse backends, QA scripts |

## Rollout flow: Shadow-Observe -> Enforcement

1. **Dry-run pilot (`shadowObserveOnly = 1`)**: collects full telemetry and talks to `KRY_IdentityServer`, logging verdicts and dossiers while **always returning `KRY_DECISION_ALLOW`** to your app. Lets you audit real-world false positives with zero user friction.
2. **Soft gates (no ban)**: enable `GATE_EXIT_VM`, `GATE_EXIT_CLOUD_PC`, and `GATE_DISABLE_SPOOFER`. Every soft gate writes a signed JSON appeal receipt (`KRYINC-*`) without issuing a ban.
3. **Full enforcement**: enable `BLOCK_REID_OR_BAN` for confirmed ban evasion, post-ban tracer hits, and attestation forgery.

## C++20 (CMake)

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

## Unity / C# (EAC companion)

```csharp
using Kry.IdentityShield;

bool canQueue = AntiCheatCompanionGate.RunPreMatchGate(
    serverHost: "127.0.0.1",
    serverPort: 47777,
    accountId: "Player_12345",
    tenantSalt: "MY_STUDIO_SECRET",
    shadowObserveOnly: true, // set to false after pilot validation
    out string uiMessage,
    out ServerVerdict verdict);
```

## Python client + REST gateway

```python
from kry_identity_shield import ShieldClient, ShieldGatewayClient

shield = ShieldClient(shadow_observe_only=True, tenant_salt="MY_SAAS_TENANT")
audit = shield.collect_audit()
verdict = shield.verify_with_server("127.0.0.1", 47777, "user_991")

gateway = ShieldGatewayClient("http://127.0.0.1:8080", api_key="KRY_B2B_API_KEY_2026")
dossiers = gateway.list_dossiers()
```

## Decision codes

| Decision | Code | Meaning |
|---|---:|---|
| `ALLOW` | `0` | Clean bare-metal host |
| `SHADOW_WATCH` | `1` | Soft anomaly or behavioral echo; allow entry and log only, never auto-ban |
| `GATE_REMEDIATE` | `2` | Ask user to unload a vulnerable driver or resolve compliance check (no ban) |
| `GATE_DISABLE_SPOOFER` | `3` | Spoofing detected with no prior ban link; ask user to disable spoofer (no ban + appeal receipt) |
| `BLOCK_REID_OR_BAN` | `4` | Confirmed ban evasion, crypto forgery, or active fraud cluster |
| `GATE_EXIT_VM` | `6` | Guest VM detected (VMware/VirtualBox/KVM/Hyper-V Guest); ask user to exit VM (no ban) |
| `GATE_EXIT_CLOUD_PC` | `7` | Cloud PC / RDP streaming farm detected; ask user to run locally (no ban) |
