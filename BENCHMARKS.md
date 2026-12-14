# KRY Identity Shield 1.0 — Benchmarks & Threat Matrix

All metrics and charts in this report are reproducible locally via [`ml/run_benchmarks.py`](ml/run_benchmarks.py) and the automated verification suites under `ml/verify_*.py`.

> **Methodology & Transparency**
> - **Bare-Metal Timing & Zero-FP Host Tests**: Executed live on a real Windows 11 x64 bare-metal machine (`AMD Ryzen`, `Gigabyte A520M S2H`, `AMD fTPM 3.58.0.5`, `NVIDIA GeForce RTX 4060`, `HOST_VBS_ROOT`, active WireGuard/MTU-1400 VPN, VMware virtual NICs).
> - **Adversarial & Private Bypass Matrix**: Evaluated across (a) **11 automated end-to-end protocol verification suites** running live `KRY_IdentityServer.exe` + `KRY_AntiSpoof_CLI.exe` + the 8-model CUDA sidecar, and (b) **54,000 held-out validation samples** (`26,000` real-world benign profiles, `24,000` attack profiles across 14 spoofer/bypass archetypes, and `4,000` unseen Zero-Day OOD combinations) from the Hardware Atlas 250k benchmark. These evaluate attack mechanisms and cross-layer telemetry contradictions rather than executing third-party commercial spoofer binaries.

> **Important Reality Check — Targeted High-Quality Spoofing vs. Attacker Stability**
> - **Against direct, high-quality, target-aware spoofing** (e.g., a custom Ring-0 driver or hypervisor engineered specifically to patch every probe in this stack consistently), **single-session detection efficiency drops sharply**. The 100% figures below measure synthetic/real-world-grounded telemetry distributions and general-purpose spoofer contradictions — not a bespoke attacker who has reverse-engineered and patched every single collector.
> - **However, even against a high-end attacker, there is never lasting stability**: maintaining clean consistency across silicon physics (4-crystal drift, D3D11 GPU PUF, cache latency), firmware/OEM graphs, 7-way OS archaeology, behavioral kinematics, and continuous mid-session heartbeats over weeks of Windows/driver updates is fragile. A single missed stratum, runtime leak, or cross-session slip breaks the chain and re-links the identity.

---

## 1. Per-Class Spoofer & Private Bypass Detection (54,000 Held-Out Samples)

![KRY Identity Shield 1.0 Per-Class Spoofer & Private Bypass Benchmark](docs/assets/spoofer_detection_matrix.png)

### Threat Matrix: Which Spoofers & Private Techniques Fail (and Where)

| Attack Class / Private Technique | Mechanism | Primary Detection Layer(s) | Default Enforcement |
|---|---|---|---|
| **User-Mode HWID Spoofers** | MinHook / Detours / Frida hooks on `GetSystemFirmwareTable`, `DeviceIoControl`, WMI/Registry | **Disk-Backed 12-API Anti-Hook Scanner** (compares live prologues against clean `C:\Windows\System32\` PE on disk), `Nt*` vs. WinAPI split | `GATE_DISABLE_SPOOFER` *(No Ban)* |
| **Commercial Temp Kernel (StorPort / NDIS)** | `disk.sys` / `stornvme` / `ndis.sys` hooks + random serial/MAC generators | **SSD Vendor Serial Grammar Validator**, **NIC PCIe ↔ MAC OUI**, **RFC 8415 `Dhcpv6DUID`** (retains OOBE timestamp + factory MAC), `MountedDevices` split | `GATE_DISABLE_SPOOFER` or `BAN` *(if linked)* |
| **Perm EFI DXE / AMIDEWIN Flash** | SMBIOS/UUID patching via `AMIDEWIN` or pre-boot EFI DXE driver | **Motherboard OEM Consistency Graph** (`PCIe SUBSYS` contradicts SMBIOS vendor, or blanked DMI on locked Dell/HP/Lenovo), `TPM2` PCR1 / raw `TPMS_ATTEST` | `GATE_DISABLE_SPOOFER` or `BAN` |
| **Private BYOVD / `kdmapper` Loaders + Cleaners** | Vulnerable driver mapping + event/cache wiping | **Loader Paleontology** (deleted mapper ghosts & wiped cache forensics) + Ring-3 SCM active driver audit | `GATE_DISABLE_SPOOFER` |
| **Tier-0 Kernel Spoofer (Same Windows OS)** | Spoofs 100% of classic HWIDs + wipes all 14 local ban tracers | **7-Way OS Archaeology** (`MachineSID`, NTFS 100ns birth timestamps, `DriverStore`, `CBS`, `Dhcpv6DUID`, `NetGraveyard`) → **forces full Windows reinstall** | `BAN` *(OS Re-ID)* |
| **Tier-0 Kernel Spoofer + Full Clean Windows Reinstall** | 100% classic HWIDs spoofed + fresh OS install | **Silicon Abyss (`KryReIdSiameseV11`, 64-d)** — **D3D11 GPU Compute PUF**, **4-Crystal Clock Drift** (QPC/GPU/WASAPI/VBlank), **Core-to-Core Atomic Cache Matrix**, `DXGI_OUTPUT_DESC1` panel colorimetry | `BAN` / `SHADOW_WATCH` *(Bare-Metal Re-ID)* |
| **Ring-1 Hypervisor / Stealth KVM / Guest VMs** | EPT/TSC spoofing, KVM GPU passthrough, VMware / VirtualBox / Hyper-V Guest | Cross-core `RDTSC`/`CPUID` ratios + firmware/PCIe artifacts (`0% FP` on Win11 `HOST_VBS_ROOT` & WSL2) | `GATE_EXIT_VM` *(No Ban)* |
| **Private PCIe DMA (FPGA / FT601) + KMBox** | Cloned FPGA DMA card + 2nd-PC mouse injection | PCIe config/FT601 audit + **CLFLUSH/RDTSCP Bus Snoop Jitter** + **Memory Tripwire** (4 untouched `MEM_COMMIT` decoy pages) + **HID Dual-Injection** + **Self-Kinematic Bifurcation** | `GATE_REMEDIATE` / `BAN` *(on Tripwire hit)* |
| **Cloud PC / Headless Streaming Farms** | Shadow PC, GeForce NOW, active RDP streaming | Active RDP / vGPU / headless display stack detector | `GATE_EXIT_CLOUD_PC` *(No Ban)* |
| **Smurfs, Account Boosters & Promo Farms** | Multi-accounting on new PCs, account takeovers, stolen telemetry replay | **Dual-Passport (`KRYH` 64-d + Cancelable `Q_tenant`)** + **CLIP `KryEntangledNet`** + **Active Micro-Reflex Challenge** + **GNN-GAT** cluster graph | `SHADOW_WATCH` / MMR Routing / `BAN` *(on crypto forgery)* |
| **Private Subtle Stealth & Unseen Zero-Day Combos** | No single hard C++ heuristic triggered; subtle multi-subsystem drift | **`KryTitanSpoofNetV12` (34.44M, 8L SwiGLU + MAE-OOD)** cross-subsystem attention & reconstruction energy | `GATE_DISABLE_SPOOFER` / `OOD_SHADOW_WATCH` |

---

## 2. 8-Model CUDA Ensemble Footprint & Live Latency (RTX 4060)

![KRY Identity Shield 1.0 CUDA Ensemble Footprint & Latency](docs/assets/ensemble_latency_and_params.png)

Measured live on a single consumer **NVIDIA GeForce RTX 4060 (8 GB VRAM)** (`warmup=20`, `iters=120`, single-sample batch=1):

| Component / Model | Size / Scope | Measured Latency |
|---|---|---:|
| **Ring-3 Full Pre-Launch SDK Audit** | 4-Crystal PUF + D3D11 GPU PUF + 12-API Anti-Hook + OEM/SSD Atlas + OS Archaeology | **`5.5 – 6.4 s`** *(once at launch)* |
| **Runtime Heartbeat Diff** | Background 500 ms frame-safe driver/MAC/registry/VM check | **`< 1.0 ms`** |
| `KryTitanSpoofNetV12` | `34.44M` params (8L SwiGLU + MAE-OOD, `96-d`) | **`9.02 ms`** |
| `KryOmniFoundation24M` | `23.97M` params (Temporal `72 × 48` + MAE-OOD) | **`7.66 ms`** |
| `KryReIdSiameseV11` | `21.19M` params (Bare-Metal `64-d` Re-ID) | **`6.19 ms`** |
| `KryEntangledNet` | `8.01M` params (CLIP `32-d` HW ↔ `64-d` Human) | **`11.66 ms`** |
| `KryHumanPassportNet` | `5.54M` params (`64-d` → `128-d` vMF Passport) | **`6.14 ms`** |
| `KryBioReIdNet` | `3.17M` params (`26-d` Motor Biometrics) | **`2.93 ms`** |
| `KryGraphGnnCluster` | `2.97M` params (2-Layer GAT Cluster Graph) | **`3.76 ms`** |
| `KrySpooferDnaV6` | `2.44M` params (`44-d` Spoofer Artifact DNA) | **`2.68 ms`** |
| **Total 8-Model Ensemble** | **`101.72M` params** | **`50.04 ms`** *(sequential, `b=1`)* |

---

## 3. Probability & Zero-Day MAE-OOD Separation (Zero Overlap)

![KRY Identity Shield 1.0 Probability & Zero-Day OOD Separation](docs/assets/ood_separation_distribution.png)

### Hard Zero-FP Controls Verified End-to-End

Every release must pass strict **0.000% False-Positive** controls before shipping:
- **26,000 held-out real-world benign profiles** in `KryTitanSpoofNetV12`: **`0 / 26,000` flagged (`0.000% FPR`)**, `99.98%` classification accuracy.
- **Legitimate DIY OEM quirks** (`"Default string"` on Gigabyte/MSI/ASRock) + Win11 `HOST_VBS_ROOT` + active VPN → **`ALLOW TIER-1`**.
- **Legitimate GPU / SSD hardware upgrades** (420-day install birth skew) → **`ALLOW TIER-1`**.
- **Identical retail twin PCs** (cybercafe / same motherboard + CPU + GPU model) → **`ALLOW`** (distinct silicon PUF, panel colorimetry, and OS archaeology).
- **Secondhand used GPU buyers** (shares GPU Compute PUF only, different chassis/board/OS) → **`ALLOW`**.
- **Sibling / family member on the same PC** (`KRYM` shared, distinct `KRYH` motor kinematics) → **No false smurf link**.
- **New PC learners** (unstable motor kinematics, low maturity) → **Maturity-damped (`0% FP`)**.
- **Hardware developers** (Arduino COM port, Blender 40% GPU compute, VMware host virtual NICs) → **`ALLOW`**.

---

## 4. Honest Ring-3 Security Boundaries & Limitations

Transparency matters in security engineering. Pure Ring-3 has well-defined physical boundaries:

1. **Full Physical Hardware Replacement + Fresh OS + New Network**: Replacing motherboard, CPU, GPU, storage, monitor, and router produces a genuinely distinct `KRYM` hardware identity (by design, to prevent false bans). Only soft behavioral correlation (`KRYH` → `SHADOW_WATCH`, never an automatic ban) applies.
2. **Bespoke Target-Specific Ring-0 / Hypervisor Rootkit**: Because KRY Identity Shield intentionally installs **no kernel driver**, an attacker who writes a custom kernel driver or hypervisor specifically targeting every single open-source probe in this repository *and* consistently spoofs all firmware tables, OEM relations, SSD grammars, clock domains, GPU compute timings, and reinstalls Windows can theoretically evade Ring-3 checks. The engineering goal is to break all commodity/mid/private general-purpose spoofers and push targeted bypass cost above the cost of a new machine while keeping **0% BSOD risk and 0% admin friction**.

---

## 5. Reproduce Locally

```bat
:: 1. Regenerate all live RTX latency measurements + 3 dark-theme PNG charts
python ml\run_benchmarks.py

:: 2. Run end-to-end adversarial & Zero-FP verification suites
python ml\verify_v12_titan_atlas.py          # 11/11 PASS
python ml\verify_v11_silicon_abyss.py        # 10/10 PASS
python ml\verify_v10_entangled_physics.py    # 10/10 PASS
python ml\verify_obf_and_decoys.py           #  5/5 PASS (0 plaintext leaks in DLL)
```
