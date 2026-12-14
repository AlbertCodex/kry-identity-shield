# KRY Identity Shield 1.0

[![Version](https://img.shields.io/badge/release-v1.0.0-0A84FF?style=for-the-badge)](https://github.com/AlbertCodex/kry-identity-shield/releases/tag/v1.0.0)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue?style=for-the-badge)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%20x64-0078D6?style=for-the-badge)](#quickstart)
[![Privilege](https://img.shields.io/badge/ring--3-No%20Driver%20%7C%20No%20Admin-2EA043?style=for-the-badge)](#what-it-collects-and-checks)
[![SDK](https://img.shields.io/badge/SDK-C%20%7C%20C%2B%2B20%20%7C%20C%23%20Unity%20%7C%20Python-8957E5?style=for-the-badge)](sdk/README.md)
[![Benchmarks](https://img.shields.io/badge/benchmarks-54k%20Eval%20%7C%200%25%20FPR-3fb950?style=for-the-badge)](BENCHMARKS.md)

User-mode (Ring-3) hardware identity, anti-spoofing, and anti-abuse SDK for Windows x64. Runs without a kernel driver, without admin rights, and without shipping raw hardware serials off the client.

Built for two situations:
- Indie / mid-size games running Free EAC, BattlEye, or a custom anti-cheat where basic HWID bans get bypassed by free spoofers in 5 minutes and smurfing wrecks matchmaking.
- Desktop SaaS, AI apps, and cloud clients dealing with multi-account trial/promo farming and VM farms, where asking users to install a kernel driver is out of the question.

---

## What it collects and checks

### Silicon timing & Hardware Atlas (Ring-3)
- **4-crystal clock drift**: measures relative drift across QPC/TSC, D3D11 GPU timestamps, WASAPI shared-mode audio DSP (`IAudioClock` fed with silent buffers so it works even with nothing playing), and display VBlank timing.
- **D3D11 compute PUF**: runs a small HLSL `cs_5_0` compute shader to measure per-GPU `Alu/Bank` and `Stride/Alu` timing ratios directly on the physical die.
- **Core-to-core atomic cache matrix**: pins threads across logical cores to measure atomic bounce latency alongside extended CPUID topology.
- **On-disk API hook check**: reads clean PE images from `C:\Windows\System32\` and diffs the prologues of 12 HWID-related Win32/NT APIs in memory to catch MinHook, Detours, Frida, and user-mode spoofer trampolines.
- **Board OEM graph (`PCIe SUBSYS` vs SMBIOS)**: compares chipset/LAN/audio PCIe subsystem vendors against raw SMBIOS tables. Handles normal DIY board quirks (like `"Default string"` on Gigabyte, MSI, and ASRock) without penalizing clean users, while catching cross-vendor AMIDEWIN/EFI flashes and wiped DMI fields on locked Dell/HP/Lenovo boards.
- **SSD serial grammar & NIC OUI checks**: validates disk serials against real vendor formats (Samsung, WD, Crucial, Kingston, SK Hynix, Toshiba, Sabrent) and checks physical PCIe NIC vendors against permanent MAC OUI prefixes.
- **Raw firmware & peripheral anchors**: raw SMBIOS structures (`Types 0/4/7/8/9/17/19/41`), ACPI tables (`OEM/BGRT/FPDT/DMAR/TPM2/SSDT`), raw TBS `TPM2_GetCapability` + `TPMS_ATTEST` ECDSA quotes, `DXGI_OUTPUT_DESC1` panel colorimetry, local Bluetooth radio `BTH_ADDR`, SetupDi PCIe location paths, and multi-drive geometry.

### OS archaeology & VM/Cloud separation
- **7-way OS timeline check**: correlates RFC 8415 `Dhcpv6DUID` (`DUID-LLT` OOBE timestamp + factory MAC), `Tcpip/NetBT` interface history, `DriverStore` + `CBS` servicing logs, `MachineSID`, NTFS root directory 100ns birth timestamps, `SetupAPI` first-boot logs, and registry genealogy. Partial OS cleaners leave clear timestamp contradictions; a full Windows reinstall still leaves bare-metal silicon strata behind.
- **Guest VM vs Win11 VBS**: separates normal bare-metal Windows 11 machines with VBS/HVCI/WSL2 enabled (`HOST_VBS_ROOT`, 0% FP) from actual Guest VMs (VMware, VirtualBox, QEMU/KVM, Hyper-V Guest, KVM passthrough) and Cloud PC / RDP streaming sessions.

### Machine & Behavioral Passports (`KRYM` + `KRYH`)
- **Machine passport (`KRYM-...`)**: non-expiring salted hardware graph hash. Raw serials, MACs, SIDs, and DUIDs are domain-separated salted HMAC-SHA256 digests computed on the client.
- **Cancelable human passport (`KRYH-...`)**: 64-d motor kinematics (including 8-12 Hz physiological wrist tremor DFT and HID-to-silicon sync) projected through a per-tenant orthogonal BioHash (`Q_tenant`). Cannot be linked across different games/tenants, cannot be inverted back to PII, and damps low-maturity profiles so new PC users are not flagged.
- **Mid-match checks**: self-kinematic bifurcation (compares ambient vs combat input), active micro-reflex challenge, dual-`hDevice` KMBox/DMA mouse injection detection, and an optional opt-in blinded cross-studio ban oracle (confirmed bans only).

### 8-model CUDA sidecar (~101.7M params total)
Runs locally in `ml/kry_antispoof_sidecar.py` on a single consumer GPU (tested on an 8 GB RTX 4060):

| # | Model | Params | Input | Purpose |
|---|---|---:|---|---|
| 1 | `KryTitanSpoofNetV12` | 34.44M | `96-d` (16x6) | 8-layer Pre-Norm SwiGLU transformer + MAE-OOD detector across hardware/OS subsystems |
| 2 | `KryOmniFoundation24M` | 23.97M | `72x48` temporal | Continuous runtime telemetry + MAE-OOD anomaly model |
| 3 | `KryReIdSiameseV11` | 21.19M | `64-d` pair | Bare-metal Siamese Re-ID surviving Tier-0 spoofing + OS reinstall |
| 4 | `KryEntangledNet` | 8.01M | `32-d` HW / `64-d` Human | Cross-modal check catching stolen/replayed human profiles on a different machine |
| 5 | `KryHumanPassportNet` | 5.54M | `64-d` -> `128-d` vMF | Cancelable human passport, smurf/booster attribution, and bot detection |
| 6 | `KryBioReIdNet` | 3.17M | `26-d` motor pair | Motor biometric Re-ID with learner maturity gating |
| 7 | `KryGraphGnnCluster` | 2.97M | Dynamic graph | 2-layer GAT for multi-hop ban evasion chains and promo-abuse farms |
| 8 | `KrySpooferDnaV6` | 2.44M | `44-d` artifact DNA | Spoofer family attribution and wave-cluster matching |

### Wire protocol & DLL hardening
- Ephemeral ECDH P-256 key exchange with per-line HMAC-SHA256 (no static transport PSK).
- Server-compiled 5-layer ephemeral challenge VM verifying code CRC, live ambient hardware anchors, and active silicon/reflex challenges.
- Compile-time string cipher (`consteval` SplitMix64 + RAII `SecureZeroMemory` stack wipe) covering sensitive paths, DLL names, and HLSL shaders (`0/12` plaintext leaks in `KRY_AntiSpoof.dll`).

---

## Architecture

```mermaid
flowchart LR
    subgraph Client["Windows x64 Ring-3 Client (No Driver / No Admin)"]
        SDK["KRY_AntiSpoof.dll<br/>(C / C++20 / C# Unity / Python)"]
        S1["Silicon PUF &amp; Hardware Atlas<br/>(GPU PUF, 4-Crystal, API Anti-Hook, OEM Graph)"]
        S2["OS Archaeology &amp; Kinematics<br/>(7-Way Timeline, VM/Cloud, KRYH 64-d)"]
        VM["5-Layer Ephemeral Challenge VM<br/>+ ECDH P-256 Transport"]
        SDK --> S1 & S2 --> VM
    end

    subgraph Backend["Verification Backend"]
        SRV["KRY_IdentityServer.exe<br/>(ECDH, TPM Quote, SPRT, Dossiers)"]
        ML["CUDA Neural Sidecar<br/>(8 Models, 101.7M Params)"]
        GW["REST API Gateway &amp; Console<br/>(kry_api_gateway.py)"]
        SRV <--> ML
        GW <--> SRV
    end

    VM <-->|"ECDH-P256 + HMAC-SHA256"| SRV
```

---

## Benchmarks & Threat Matrix

Full per-class numbers, RTX 4060 inference timings, OOD distributions, and honest Ring-3 limits are in **[BENCHMARKS.md](BENCHMARKS.md)** (reproducible with `python ml/run_benchmarks.py`).

> Note: the charts below evaluate general-purpose spoofer archetypes on our 54k held-out Hardware Atlas benchmark, not live third-party commercial spoofer binaries. Against direct, high-quality, target-aware Ring-0/hypervisor spoofing built specifically against these checks, single-session detection efficiency drops sharply. Even then, the attacker does not get lasting stability: keeping firmware/OEM relations, silicon clock and GPU PUF timing, 7-way OS archaeology, and runtime heartbeats consistent across Windows/driver updates and sessions is fragile, and a single slip re-links the machine.

![KRY Identity Shield 1.0 Per-Class Spoofer & Private Bypass Benchmark](docs/assets/spoofer_detection_matrix.png)

![KRY Identity Shield 1.0 CUDA Ensemble Footprint & Latency](docs/assets/ensemble_latency_and_params.png)

---

## Repo layout

Every source file is kept under 1,000 lines:

```text
kry-identity-shield/
├── include/
│   ├── kry_antispoof_sdk.h         # C-ABI SDK 1.0 header
│   ├── kry_protocol.hpp            # Shared telemetry & identity structs
│   └── kry_kernel_ioctl.h          # Optional Ring-0 bridge header
├── sdk/
│   ├── README.md                   # C / C++20 / C# Unity / Python integration guide
│   ├── CMakeLists.txt              # KRY::IdentityShield IMPORTED CMake target
│   ├── kry_antispoof_dll.cpp       # KRY_AntiSpoof.dll C-ABI exports
│   ├── include/kry_identity_shield.hpp
│   ├── csharp/KryIdentityShield.cs
│   ├── python/kry_identity_shield.py
│   └── examples/cpp_anticheat_companion.cpp
├── core/                           # Ring-3 collectors, PUF, Atlas, VM & crypto
├── server/
│   ├── kry_identity_server.cpp     # Server main loop, HELLO & HEARTBEAT
│   ├── server_models.hpp           # Shared state & sidecar RPC client
│   ├── server_storage.hpp/.cpp     # DB, device ledger, dossiers & human passports
│   ├── server_telemetry.hpp        # Two-stage TELEMETRY correlation & verdict
│   ├── server_telemetry_stage1.cpp
│   ├── server_telemetry_stage2.cpp
│   └── kry_api_gateway.py          # B2B HTTP REST API & web console
├── cli/main.cpp                    # Local audit, verbose dump & live test CLI
├── ml/
│   ├── kry_antispoof_sidecar.py    # 8-model CUDA sidecar
│   ├── run_benchmarks.py           # Live latency benchmark & chart generator
│   ├── train_*.py                  # RTX 4060 training scripts
│   └── verify_*.py                 # End-to-end adversarial & Zero-FP test suites
├── examples/demo_app.cpp           # Minimal C-ABI example
├── bindings/                       # Backward-compatible C#, Node.js, Python bindings
└── build.bat                       # MSVC x64 Release build script (5 binaries)
```

---

## Quickstart

### 1. Build (Windows x64)
Requires Visual Studio 2022 / EWDK (`cl.exe`, `ml64.exe`, Windows 10/11 SDK):

```bat
build.bat
```

Outputs in `x64\Release\`:
- `KRY_AntiSpoof.dll` + `KRY_AntiSpoof.lib`
- `KRY_AntiSpoof_CLI.exe`
- `KRY_IdentityServer.exe`
- `KRY_DemoApp.exe`
- `KRY_CompanionExample.exe`

You can also grab prebuilt Windows x64 binaries from [Releases](https://github.com/AlbertCodex/kry-identity-shield/releases/tag/v1.0.0).

### 2. Run a local audit (no server needed)
```bat
x64\Release\KRY_AntiSpoof_CLI.exe --audit
```

### 3. Run the full stack locally
```bat
:: Terminal 1: 8-model CUDA sidecar (PyTorch + CUDA, weights in ml/weights/)
python ml\kry_antispoof_sidecar.py --port 47999

:: Terminal 2: Identity verification server
x64\Release\KRY_IdentityServer.exe --port 47777 --ml-sidecar-port 47999 --db kry_server_db.txt

:: Terminal 3: REST API & web console
python server\kry_api_gateway.py --port 8080 --db kry_server_db.txt
```

### 4. Integrate into a game or desktop app
See **[sdk/README.md](sdk/README.md)** for CMake, C++20, C#/Unity, and Python examples. There is a `shadowObserveOnly = 1` flag so you can run telemetry in dry-run mode first without blocking anyone.

---

## Model weights & datasets

Trained PyTorch checkpoints (`ml/weights/*.pt`) and generated `.npz` datasets are not committed to Git. You can regenerate and train them locally on an 8 GB RTX 4060:

```bat
python ml\train_v12_titan_rtx4060.py
python ml\train_v11_silicon_abyss_reid_rtx4060.py
python ml\train_v10_entangled_net_rtx4060.py
python ml\train_v9_joint_passport_rtx4060.py
```

---

## Verification suites

```bat
python ml\verify_v12_titan_atlas.py          # Hardware Atlas + Titan 34.4M + Zero-Day OOD + Zero-FP (11/11)
python ml\verify_v11_silicon_abyss.py        # Bare-metal Re-ID after full OS reinstall + retail twin FP (10/10)
python ml\verify_v10_entangled_physics.py    # CLIP entanglement + Active Reflex + Federated Oracle (10/10)
python ml\verify_v65_vm_and_scorched_os.py   # Guest VM gates vs Win11 VBS host Zero-FP
python ml\verify_obf_and_decoys.py           # Zero plaintext string leaks in KRY_AntiSpoof.dll (5/5)
```

---

## Privacy & false-positive policy

- Raw hardware serials, MACs, SIDs, and DUIDs are salted HMAC-SHA256 hashed client-side before leaving the machine.
- Ambiguous or unlinked states (Guest VMs, Cloud PCs, VPNs, DIY motherboard quirks, dev machines with VMware/Hyper-V, unlinked spoofers) return explicit non-ban soft gates with signed JSON appeal receipts (`KRYINC-*`) instead of issuing permanent bans.
- Post-ban tracer tests run only inside isolated temp sandbox folders (`Found=0/14` verified on the host after every test run).

---

## License

Licensed under the **[Apache License, Version 2.0](LICENSE)**.
