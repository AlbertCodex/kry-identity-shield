# KRY Identity Shield 1.0

[![Version](https://img.shields.io/badge/release-v1.0.0-0A84FF?style=for-the-badge)](https://github.com/AlbertCodex/kry-identity-shield/releases/tag/v1.0.0)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue?style=for-the-badge)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%20x64-0078D6?style=for-the-badge)](#quickstart)
[![Privilege](https://img.shields.io/badge/ring--3-Zero%20Driver%20%7C%20Zero%20Admin-2EA043?style=for-the-badge)](#key-capabilities)
[![SDK](https://img.shields.io/badge/SDK-C%20%7C%20C%2B%2B20%20%7C%20C%23%20Unity%20%7C%20Python-8957E5?style=for-the-badge)](sdk/README.md)
[![ML](https://img.shields.io/badge/CUDA%20Ensemble-8%20Models%20%7C%20101.7M%20Params-F78166?style=for-the-badge)](#4-8-model-cuda-neural-ensemble-10173m-parameters)
[![Benchmarks](https://img.shields.io/badge/benchmarks-54k%20Eval%20%7C%200%25%20FPR-3fb950?style=for-the-badge)](BENCHMARKS.md)

**Pure User-Mode (Ring-3) Hardware Identity, Anti-Spoofing, Dual-Passport & Anti-Abuse Platform for Windows x64**

> **Zero Kernel Driver · Zero Admin Privileges · Zero BSOD Risk · Zero Raw PII**

KRY Identity Shield 1.0 is a standalone hardware identity and anti-spoofing engine designed for two core markets:

1. **Game Studios & Anti-Cheat Companion** — Pairs cleanly alongside Free EAC, BattlEye, or custom anti-cheat stacks to eliminate HWID-ban evasion, Tier-0/EFI/kernel spoofers, DMA/KMBox injection, Cloud PC streaming farms, and smurfing/account-boosting rings.
2. **B2B Desktop SaaS, AI & Cloud Apps** — Stops multi-account free-trial farming, promo-credit abuse, virtual-machine farms, and automated desktop bot operators without requiring kernel-level installation.

---

## Key Capabilities

### 1. Bare-Metal Silicon Physics & Hardware Atlas (Ring-3)
- **4-Crystal Silicon PUF**: Measures hardware clock-domain drift across QPC/TSC, D3D11 GPU timestamps, WASAPI shared-mode audio DSP (`IAudioClock`), and display VBlank timing.
- **D3D11 HLSL `cs_5_0` GPU Compute PUF**: Captures per-die silicon timing ratios (`Alu/Bank`, `Stride/Alu`) directly from the physical GPU execution units.
- **CPU Microcode & Core-to-Core Atomic Cache Matrix**: Pinned cross-core atomic bounce latency profiles plus extended CPUID topology.
- **Disk-Backed Ring-3 HWID API Inline-Hook Scanner**: Compares 12 critical Win32/NT APIs in memory against clean `C:\Windows\System32\` PE images on disk to detect MinHook, Detours, Frida, and user-mode spoofer trampolines with 0% false positives.
- **Real-World Motherboard OEM Quirk & Consistency Graph**: Cross-checks `PCIe SUBSYS` IDs against raw SMBIOS tables. Recognizes legitimate DIY OEM defaults (Gigabyte, MSI, ASRock) while catching AMIDEWIN/EFI cross-vendor spoofs (`OEM_SUBSYS_VS_SMBIOS_CONFLICT`) and wiped Tier-1 OEM DMI tables (`Dell`/`HP`/`Lenovo`).
- **Real-World SSD Vendor Serial Grammar & NIC OUI Coherence**: Validates storage serials against real vendor formats (Samsung, WD, Crucial, Kingston, SK Hynix, Toshiba, Sabrent) and checks PCIe NIC vendors against permanent MAC OUI prefixes.
- **Raw Non-Serial Firmware & Peripherals**: Raw SMBIOS structure hashes (`Types 0/4/7/8/9/17/19/41`), raw ACPI tables (`OEM/BGRT/FPDT/DMAR/TPM2/SSDT`), raw TBS `TPM2_GetCapability` + hardware `TPMS_ATTEST` ECDSA quotes, `DXGI_OUTPUT_DESC1` factory panel colorimetry, Bluetooth local radio `BTH_ADDR`, `SetupDi` PCIe location paths, and multi-drive geometry.

### 2. OS Archaeology & Scorched-OS Persistence
- **7-Way Contradiction Engine**: Cross-validates RFC 8415 `Dhcpv6DUID` (`DUID-LLT` OOBE timestamp + factory MAC), `Tcpip/NetBT` interface graveyards, `DriverStore` + `CBS` servicing timelines, `MachineSID`, NTFS root directory 100ns creation timestamps, `SetupAPI` first-boot logs, and registry genealogy.
- **Forces Full OS Reinstall Against Tier-0 Spoofers**: Partial OS cleaners leave deterministic timeline contradictions; even a complete clean Windows reinstall retains bare-metal silicon strata for cross-session Re-ID.
- **Accurate Guest VM vs. Host VBS Separation**: Distinguishes legitimate Windows 11 `HOST_VBS_ROOT` / WSL2 bare-metal machines (`0% FP`) from real Guest VMs (`VMware`, `VirtualBox`, `QEMU/KVM`, `Hyper-V Guest`, `Stealth KVM Passthrough`) and Cloud PC / RDP farms (`Shadow`, `GeForce NOW`, `Parsec` headless).

### 3. Dual-Passport Identity Fabric (`KRYM` + `KRYH`) & Zero-PII
- **Machine Identity Passport (`KRYM-...`)**: Permanent, non-expiring salted hardware identity graph.
- **Cancelable Human Behavioral Passport (`KRYH-...`)**: 64-d motor kinematics (including 8–12 Hz physiological wrist micro-tremor DFT and HID-to-silicon sync) projected through a tenant-specific orthogonal **Cancelable BioHash `Q_tenant`**. Unlinkable across different studios, mathematically non-invertible to PII, and protects new PC learners via maturity gating (`0% FP`).
- **Self-Kinematic Bifurcation & Active Micro-Reflex Challenge**: Detects mid-match aimbot toggles, live mouse handover to a booster, dual-`hDevice` KMBox/DMA injection, and stolen/replayed behavioral profiles.
- **Opt-In Blinded Federated Threat Oracle**: Studios can optionally share salted blinded hashes for *confirmed bans only* — clean players never leave the tenant boundary.

### 4. 8-Model CUDA Neural Ensemble (~101.73M Parameters)
All 8 models run locally in `ml/kry_antispoof_sidecar.py` on a single consumer GPU (e.g., RTX 4060, `BF16` / `FP16`, ~6–8 ms inference):

| # | Model | Params | Input | Role |
|---|---|---|---|---|
| 1 | `KryTitanSpoofNetV12` | **34.44M** | `96-d` (16 subsystems × 6) | Flagship 8-layer Pre-Norm SwiGLU Hardware Atlas Transformer + MAE-OOD Zero-Day Detector (`BenignFP=0/26,000`, `SubtleProTPR=100%`, `ZeroDayOOD=100%`) |
| 2 | `KryOmniFoundation24M` | **23.97M** | `72 × 48` temporal | Cross-feature continuous runtime telemetry + MAE-OOD anomaly engine |
| 3 | `KryReIdSiameseV11` | **21.19M** | `64-d` pair vector | Bare-metal Siamese Hardware Re-ID surviving Tier-0 spoofing + full OS reinstall (`0% FP` on identical retail twins & secondhand GPUs) |
| 4 | `KryEntangledNet` | **8.01M** | `32-d` HW ↔ `64-d` Human | CLIP-style cross-modal entanglement catching stolen/replayed human profiles |
| 5 | `KryHumanPassportNet` | **5.54M** | `64-d` → `128-d` vMF | Cancelable human motor passport, smurf/booster attribution & bot detector |
| 6 | `KryBioReIdNet` | **3.17M** | `26-d` motor pair | Motor biometric re-identification with learner-safe Zero-FP gating |
| 7 | `KryGraphGnnCluster` | **2.97M** | Dynamic graph | 2-layer GAT detecting multi-hop ban-evasion chains & promo-abuse farms |
| 8 | `KrySpooferDnaV6` | **2.44M** | `44-d` artifact DNA | Commercial spoofer family attribution & wave-cluster detection |

### 5. Zero-Trust Wire Protocol & Binary Hardening
- **Ephemeral ECDH P-256 + Per-Line HMAC-SHA256**: No static transport keys on the wire.
- **Dynamic 5-Layer Ephemeral Challenge VM**: Server compiles a fresh per-session bytecode capsule verifying code CRC, live ambient hardware anchors, and active silicon/reflex challenges.
- **Compile-Time String Hardening & Decoy Labyrinth**: Sensitive Ring-3 probes, registry paths, and HLSL shaders are compile-time encrypted (`consteval` SplitMix64 with RAII `SecureZeroMemory` stack wipe), leaving `0` plaintext leaks in `KRY_AntiSpoof.dll`.

---

## Architecture Overview

```mermaid
flowchart LR
    subgraph Client["Windows x64 Ring-3 Client (Zero Driver / Zero Admin)"]
        SDK["KRY_AntiSpoof.dll<br/>(C / C++20 / C# Unity / Python)"]
        S1["Silicon PUF &amp; Hardware Atlas<br/>(GPU PUF · 4-Crystal · API Anti-Hook · OEM Graph)"]
        S2["OS Archaeology &amp; Kinematics<br/>(7-Way Timeline · VM/Cloud · KRYH 64-d)"]
        VM["5-Layer Ephemeral Challenge VM<br/>+ ECDH P-256 Transport"]
        SDK --> S1 & S2 --> VM
    end

    subgraph Backend["Zero-Trust Verification Backend"]
        SRV["KRY_IdentityServer.exe<br/>(ECDH · TPM Quote · SPRT · Dossiers)"]
        ML["CUDA Neural Sidecar<br/>(8 Models · 101.73M Params)"]
        GW["REST API Gateway &amp; Console<br/>(kry_api_gateway.py)"]
        SRV <--> ML
        GW <--> SRV
    end

    VM <-->|"ECDH-P256 + HMAC-SHA256"| SRV
```

---

## Modular Repository Layout

Every source module is strictly modularized (all source files **≤ 1,000 lines**):

```text
KRY-Identity-Shield/
├── include/
│   ├── kry_antispoof_sdk.h         # Commercial C-ABI SDK 1.0 header
│   ├── kry_protocol.hpp            # Shared telemetry & identity data contracts
│   └── kry_kernel_ioctl.h          # Optional Ring-0 bridge contract
├── sdk/
│   ├── README.md                   # B2B & Anti-Cheat SDK 1.0 integration playbook
│   ├── CMakeLists.txt              # Drop-in KRY::IdentityShield CMake target
│   ├── kry_antispoof_dll.cpp       # KRY_AntiSpoof.dll C-ABI implementation
│   ├── include/
│   │   └── kry_identity_shield.hpp # Header-only C++17/20 RAII SDK wrapper
│   ├── csharp/
│   │   └── KryIdentityShield.cs    # C# / .NET / Unity P/Invoke SDK + EAC Companion gate
│   ├── python/
│   │   └── kry_identity_shield.py  # Python ctypes SDK + B2B HTTP REST Gateway client
│   └── examples/
│       └── cpp_anticheat_companion.cpp
├── core/                           # Pure Ring-3 collectors, PUF, Atlas, VM & crypto (25+ modules)
├── server/
│   ├── kry_identity_server.cpp     # Server entrypoint, HELLO & HEARTBEAT engine
│   ├── server_models.hpp           # Shared server state & sidecar RPC client
│   ├── server_storage.hpp/.cpp     # Persistent DB, Device Ledger, Dossiers & Human Passports
│   ├── server_telemetry.hpp        # Two-stage TELEMETRY correlation & verdict pipeline
│   ├── server_telemetry_stage1.cpp # Stage 1: Attestation, Re-ID, Device Ledger & GNN
│   ├── server_telemetry_stage2.cpp # Stage 2: Titan V12, Entangled, KRYH & Verdict policy
│   └── kry_api_gateway.py          # B2B HTTP REST API & Web Identity Console
├── cli/
│   └── main.cpp                    # Diagnostics, local audit, verbose dump & live test CLI
├── ml/
│   ├── kry_antispoof_sidecar.py    # 8-Model 101.73M CUDA inference sidecar
│   ├── train_*.py                  # RTX 4060 reproducible dataset & training pipelines
│   └── verify_*.py                 # Automated Zero-FP & adversarial verification suites
├── examples/
│   └── demo_app.cpp                # Minimal <40-line C ABI integration example
├── bindings/python/
│   └── kry_antispoof.py            # Backward-compatible Python binding alias
└── build.bat                       # One-command MSVC x64 Release build (5 binaries)
```

---

## Quickstart

### 1. Build All Windows x64 Binaries
Requires Visual Studio 2022 / EWDK (`cl.exe`, `ml64.exe`, Windows 10/11 SDK):

```bat
build.bat
```

Outputs into `x64\Release\`:
- `KRY_AntiSpoof.dll` & `KRY_AntiSpoof.lib` — Commercial SDK binary
- `KRY_AntiSpoof_CLI.exe` — Local diagnostics & live attestation client
- `KRY_IdentityServer.exe` — Zero-Trust verification server
- `KRY_DemoApp.exe` — Minimal C-ABI example
- `KRY_CompanionExample.exe` — C++20 Anti-Cheat Companion & Shadow-Pilot example

### 2. Run Local Hardware Audit (Zero Server Required)
```bat
x64\Release\KRY_AntiSpoof_CLI.exe --audit
```

### 3. Start the Full Backend Stack (ML Sidecar + Identity Server + B2B Gateway)
```bat
:: Terminal 1: 8-Model CUDA Neural Sidecar (requires PyTorch + CUDA; weights in ml/weights/)
python ml\kry_antispoof_sidecar.py --port 47999

:: Terminal 2: Zero-Trust Identity Server
x64\Release\KRY_IdentityServer.exe --port 47777 --ml-sidecar-port 47999 --db kry_server_db.txt

:: Terminal 3: B2B REST API & Web Console
python server\kry_api_gateway.py --port 8080 --db kry_server_db.txt
```

### 4. Integrate Into Your Game or B2B App
See **[sdk/README.md](sdk/README.md)** for drop-in CMake, C++20, C#/Unity (EAC/BattlEye Companion), and Python examples, including the **1-flag Shadow-Observe Dry-Run Pilot (`shadowObserveOnly = 1`)** for zero-risk production evaluation.

---

## Model Weights & Datasets

Pre-trained PyTorch checkpoints (`ml/weights/*.pt`, ~101.73M params total) and training datasets (`ml/datasets/*.npz`) are excluded from Git history to keep the repository lightweight. You can regenerate every dataset and train every model locally on a single RTX 4060 (8 GB VRAM):

```bat
python ml\train_v12_titan_rtx4060.py
python ml\train_v11_silicon_abyss_reid_rtx4060.py
python ml\train_v10_entangled_net_rtx4060.py
python ml\train_v9_joint_passport_rtx4060.py
```

---

## Benchmarks & Threat Matrix

Full per-class detection results, RTX 4060 latencies, Zero-Day OOD separation curves, and honest Ring-3 limitations are documented in **[BENCHMARKS.md](BENCHMARKS.md)** (reproducible via `python ml/run_benchmarks.py`).

> **Note on Real-World vs. Targeted Spoofing:** The charts below evaluate general-purpose spoofer archetypes on our 54k held-out Hardware Atlas benchmark. **Against direct, high-quality, target-aware Ring-0/hypervisor spoofing, single-session detection efficiency drops sharply.** Even then, however, the attacker never gets stability — keeping firmware, OEM graphs, silicon timing, 7-way OS archaeology, and runtime heartbeats permanently coherent across updates and sessions is brittle, and a single slip re-links the machine.

![KRY Identity Shield 1.0 Per-Class Spoofer & Private Bypass Benchmark](docs/assets/spoofer_detection_matrix.png)

![KRY Identity Shield 1.0 CUDA Ensemble Footprint & Latency](docs/assets/ensemble_latency_and_params.png)

---

## Verification Suites

All adversarial, Zero-FP, obfuscation, and end-to-end suites are runnable locally:

```bat
python ml\verify_v12_titan_atlas.py          # Hardware Atlas + Titan 34.4M + Zero-Day OOD + Zero-FP (11/11)
python ml\verify_v11_silicon_abyss.py        # Bare-Metal Re-ID after full OS reinstall + Retail Twin Zero-FP (10/10)
python ml\verify_v10_entangled_physics.py    # CLIP Entanglement + Active Reflex + Federated Oracle (10/10)
python ml\verify_v65_vm_and_scorched_os.py   # Guest VM Gates vs Win11 VBS Host Zero-FP
python ml\verify_obf_and_decoys.py           # Zero plaintext string leaks in KRY_AntiSpoof.dll (5/5)
```

---

## Privacy & Ethical Enforcement Guarantees

- **Zero Raw PII**: Serials, MACs, SIDs, and DUIDs are domain-separated salted HMAC-SHA256 hashes before leaving the client.
- **No False-Positive Bans on Ambiguous Signals**: Guest VMs, Cloud PCs, active VPNs, legitimate DIY motherboard quirks, developer VMs/Hyper-V, and unlinked spoofers return explicit **soft gates (`NO BAN`)** with signed JSON appeal receipts (`KRYINC-*`) instead of irreversible bans.
- **Host Hygiene**: Built-in post-ban tracer tests run inside isolated temporary sandboxes and leave zero artifacts on developer machines (`Found=0/14`).

---

## License

Licensed under the **[Apache License, Version 2.0](LICENSE)**. Commercial use, modification, distribution, and patent use are permitted under the terms of the license.
