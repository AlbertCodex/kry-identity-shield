# KRY Identity Shield 1.0: Benchmarks & Threat Matrix

All timings and plots here can be reproduced locally with [`ml/run_benchmarks.py`](ml/run_benchmarks.py) and the test scripts under `ml/verify_*.py`.

## Methodology & Caveats

- **Bare-metal timing & clean-host checks**: run live on a Windows 11 x64 desktop (AMD Ryzen, Gigabyte A520M S2H, AMD fTPM 3.58.0.5, NVIDIA GeForce RTX 4060, `HOST_VBS_ROOT`, active MTU-1400 WireGuard VPN, VMware virtual NICs).
- **Spoofer & bypass evaluation**: measured across (1) 11 end-to-end test suites running `KRY_IdentityServer.exe` + `KRY_AntiSpoof_CLI.exe` + the 8-model CUDA sidecar, and (2) 54,000 held-out samples from the Hardware Atlas 250k dataset (26,000 benign real-world configs, 24,000 attack profiles across 14 archetypes, and 4,000 held-out unseen Zero-Day OOD combos). This tests cross-layer telemetry contradictions and modeled attack mechanics, not live third-party commercial spoofer binaries.

> **Targeted high-quality spoofing vs attacker stability:**
> Against direct, high-quality, target-aware spoofing (for example, a custom Ring-0 driver or hypervisor written specifically to patch every collector in this codebase consistently), single-session detection efficiency drops sharply. The 100% rates below reflect commodity/general-purpose spoofer archetypes on our held-out benchmark, not a bespoke rootkit built against this source tree.
>
> Even for a high-end attacker, though, there is never real stability. Keeping firmware/OEM graphs, 4-crystal clock drift, GPU compute timing, 7-way OS archaeology, behavioral kinematics, and runtime heartbeats consistent across Windows updates, driver updates, and weeks of sessions is brittle. One forgotten stratum or runtime leak re-links the machine.

---

## 1. Per-class spoofer & bypass benchmark (54,000 held-out samples)

![KRY Identity Shield 1.0 Per-Class Spoofer & Private Bypass Benchmark](docs/assets/spoofer_detection_matrix.png)

### Which spoofer classes break (and where)

| Attack class / technique | How it works | What catches it | Default action |
|---|---|---|---|
| **User-mode HWID spoofers** | MinHook / Detours / Frida hooks on `GetSystemFirmwareTable`, `DeviceIoControl`, WMI/Registry | On-disk PE prologue diff against clean `System32` DLLs (12 APIs), `Nt*` vs WinAPI split | `GATE_DISABLE_SPOOFER` (no ban) |
| **Temp kernel spoofers (StorPort / NDIS)** | `disk.sys` / `stornvme` / `ndis.sys` hooks + random serial/MAC generators | SSD vendor serial grammar validator, PCIe NIC vs MAC OUI, RFC 8415 `Dhcpv6DUID` (retains OOBE second + factory MAC), `MountedDevices` split | `GATE_DISABLE_SPOOFER` or `BAN` if linked |
| **Perm EFI DXE / AMIDEWIN flash** | SMBIOS/UUID patching via `AMIDEWIN` or pre-boot EFI DXE driver | Board OEM consistency graph (`PCIe SUBSYS` contradicts SMBIOS vendor, or blanked DMI on locked Dell/HP/Lenovo), `TPM2` PCR1 / raw `TPMS_ATTEST` | `GATE_DISABLE_SPOOFER` or `BAN` |
| **BYOVD / `kdmapper` loaders + cleaners** | Vulnerable driver mapping + event/cache wiping | Loader paleontology (deleted mapper traces & wiped cache checks) + Ring-3 SCM active driver audit | `GATE_DISABLE_SPOOFER` |
| **Tier-0 kernel spoofer (same Windows install)** | Spoofs 100% of classic HWIDs + wipes all 14 local ban tracers | 7-way OS archaeology (`MachineSID`, NTFS 100ns birth timestamps, `DriverStore`, `CBS`, `Dhcpv6DUID`, `NetGraveyard`), forcing a full OS reinstall | `BAN` (OS Re-ID) |
| **Tier-0 kernel spoofer + full Windows reinstall** | 100% classic HWIDs spoofed + clean OS install | Silicon Abyss (`KryReIdSiameseV11`, 64-d): D3D11 GPU compute PUF, 4-crystal clock drift, core-to-core atomic cache matrix, `DXGI_OUTPUT_DESC1` panel colorimetry | `BAN` / `SHADOW_WATCH` (bare-metal Re-ID) |
| **Ring-1 hypervisor / Stealth KVM / Guest VMs** | EPT/TSC spoofing, KVM GPU passthrough, VMware / VirtualBox / Hyper-V Guest | Cross-core `RDTSC`/`CPUID` ratios + firmware/PCIe checks (0% FP on Win11 `HOST_VBS_ROOT` & WSL2) | `GATE_EXIT_VM` (no ban) |
| **PCIe DMA (FPGA / FT601) + KMBox** | Cloned FPGA DMA card + second-PC mouse injection | PCIe config/FT601 audit + CLFLUSH/RDTSCP bus jitter + 4-page `MEM_COMMIT` memory tripwire + HID dual-injection + self-kinematic bifurcation | `GATE_REMEDIATE` / `BAN` (on tripwire hit) |
| **Cloud PC / headless streaming farms** | Shadow PC, GeForce NOW, active RDP streaming | Active RDP / vGPU / headless display stack detector | `GATE_EXIT_CLOUD_PC` (no ban) |
| **Smurfs, boosters & promo farms** | Multi-accounting on new PCs, account takeovers, replayed profiles | Cancelable human passport (`KRYH` 64-d + `Q_tenant`), CLIP `KryEntangledNet`, active micro-reflex challenge, GNN-GAT cluster graph | `SHADOW_WATCH` / MMR routing / `BAN` (crypto forgery) |
| **Subtle stealth & unseen Zero-Day combos** | No single hard C++ rule fires; small drift across 2-4 subsystems | `KryTitanSpoofNetV12` (34.44M, 8L SwiGLU + MAE-OOD) cross-subsystem attention & reconstruction error | `GATE_DISABLE_SPOOFER` / `OOD_SHADOW_WATCH` |

---

## 2. CUDA ensemble size & live latency (RTX 4060)

![KRY Identity Shield 1.0 CUDA Ensemble Footprint & Latency](docs/assets/ensemble_latency_and_params.png)

Measured live on an **NVIDIA GeForce RTX 4060 (8 GB)** (`warmup=20`, `iters=120`, single-sample `batch=1`):

| Component / Model | Size / Scope | Measured Latency |
|---|---|---:|
| **Ring-3 full pre-launch SDK audit** | 4-Crystal PUF + D3D11 GPU PUF + 12-API anti-hook + OEM/SSD Atlas + OS archaeology | **5.5 - 6.6 s** (typical warm/cold launch) |
| **Runtime heartbeat diff** | Background 500 ms frame-safe driver/MAC/registry/VM check | **< 1.0 ms** |
| `KryTitanSpoofNetV12` | 34.44M params (8L SwiGLU + MAE-OOD, `96-d`) | **5.91 ms** |
| `KryOmniFoundation24M` | 23.97M params (Temporal `72x48` + MAE-OOD) | **6.03 ms** |
| `KryReIdSiameseV11` | 21.19M params (Bare-metal `64-d` Re-ID) | **4.16 ms** |
| `KryEntangledNet` | 8.01M params (CLIP `32-d` HW / `64-d` Human) | **9.53 ms** |
| `KryHumanPassportNet` | 5.54M params (`64-d` -> `128-d` vMF passport) | **4.93 ms** |
| `KryBioReIdNet` | 3.17M params (`26-d` motor biometrics) | **2.14 ms** |
| `KryGraphGnnCluster` | 2.97M params (2-layer GAT cluster graph) | **2.46 ms** |
| `KrySpooferDnaV6` | 2.44M params (`44-d` spoofer artifact DNA) | **2.07 ms** |
| **All 8 models sequentially** | **101.72M params** | **37.23 ms** (`b=1`) |

---

## 3. Probability & Zero-Day MAE-OOD separation

![KRY Identity Shield 1.0 Probability & Zero-Day OOD Separation](docs/assets/ood_separation_distribution.png)

### Zero-FP controls checked end-to-end

- **26,000 held-out benign profiles** (`KryTitanSpoofNetV12`): `0 / 26,000` flagged (`0.000% FPR`), `99.98%` class accuracy.
- **DIY OEM quirks** (`"Default string"` on Gigabyte/MSI/ASRock) + Win11 `HOST_VBS_ROOT` + active VPN -> `ALLOW TIER-1`.
- **Legitimate GPU / SSD upgrades** (420-day install birth skew) -> `ALLOW TIER-1`.
- **Identical retail twin PCs** (same motherboard/CPU/GPU model) -> `ALLOW` (different silicon PUF, panel colorimetry, and OS archaeology).
- **Secondhand used GPU buyer** (only GPU compute PUF matches) -> `ALLOW`.
- **Sibling on the same PC** (`KRYM` shared, different `KRYH` motor kinematics) -> no false smurf link.
- **New PC learners** (unstable motor input, low maturity) -> damped by maturity gate (`0% FP`).
- **Dev machines** (Arduino COM port, Blender 40% GPU compute, VMware host virtual NICs) -> `ALLOW`.

---

## 4. Ring-3 boundaries & limitations

1. **Full hardware swap + fresh Windows + new router**: replacing motherboard, CPU, GPU, disks, monitor, and router gives a genuinely new `KRYM` hardware identity (expected behavior so innocent buyers do not get banned). Only soft behavioral monitoring (`KRYH` -> `SHADOW_WATCH`, never an auto-ban) applies.
2. **Custom Ring-0 / hypervisor built specifically for this repo**: because there is no kernel driver, a kernel-level rootkit written directly against every probe here can spoof the Ring-3 surface in a given session if it keeps all firmware, OEM, storage, clock, and GPU timing layers coherent. The practical goal is killing commodity/mid/private general-purpose spoofers and removing stability from targeted attackers without shipping a Ring-0 driver.

---

## 5. Reproduce locally

```bat
:: Regenerate live RTX timings + all 3 charts
python ml\run_benchmarks.py

:: Run end-to-end verification suites
python ml\verify_v12_titan_atlas.py          # 11/11 PASS
python ml\verify_v11_silicon_abyss.py        # 10/10 PASS
python ml\verify_v10_entangled_physics.py    # 10/10 PASS
python ml\verify_obf_and_decoys.py           #  5/5 PASS (0 plaintext leaks in DLL)
```
