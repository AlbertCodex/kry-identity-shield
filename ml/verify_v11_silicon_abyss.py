"""
KRY Anti-Spoofing 11.0 "Silicon Abyss & OS Archaeology" — Live E2E Verification Suite
=====================================================================================
Tests ALL v11.0 bare-metal HWID & OS archaeology breakthroughs against live binaries
+ upgraded 64-d KryReIdSiameseV11 (21.19M) in the 7-Model (~67.3M) CUDA Sidecar:
  1) Real Bare-Metal Host Audit: D3D11 HLSL GPU Compute PUF, Core-to-Core Atomic Matrix,
     Raw SMBIOS Struct, Raw ACPI FW, Raw TBS TPM2_GetCapability, PCIe SUBSYS, Dhcpv6DUID,
     DriverStore & CBS -> Contra11=0(NONE), TRUST SCORE GREEN (0% FP!)
  2) Clean Baseline Live Session -> ALLOW TIER-1 + siliconAbyssV11 persisted in *.dossiers.jsonl
  3) Dhcpv6DUID RFC 8415 Baked-In Factory MAC Contradiction -> GATE_DISABLE_SPOOFER (NO BAN)
  4) PCIe FirstInstallDate Device-Birth Temporal Skew -> GATE_DISABLE_SPOOFER (NO BAN)
  5) 7-Way OS Chronology Cleaner Impossibility -> GATE_DISABLE_SPOOFER (NO BAN)
  6) Seed Banned Cheater (V11BannedCheater) -> BAN TIER-3
  7) Zero-FP Hard Negative #1: Identical Retail Twin PC (same mobo/CPU/GPU/BIOS/TPM model) -> ALLOW TIER-1!
  8) Zero-FP Hard Negative #2: Secondhand Used GPU Buyer (exact same GPU die PUF!) -> ALLOW TIER-1!
  9) ULTIMATE BOSS: Tier-0 Spoofer (100% classic HWIDs spoofed, 0/14 tracers) + FULL CLEAN
     WINDOWS REINSTALL (100% OS DNA/Dhcpv6DUID/DriverStore wiped!) -> CAUGHT BY STRATUM 0/1/2
     SILICON ABYSS + 64-d KryReIdSiameseV11 -> VERDICT BAN TIER-3!
 10) Host Hygiene Check -> Found=0/14 | RecoveredToken=<none>
"""

import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "x64" / "Release" / "KRY_AntiSpoof_CLI.exe"
SRV = ROOT / "x64" / "Release" / "KRY_IdentityServer.exe"
SIDECAR = ROOT / "ml" / "kry_antispoof_sidecar.py"

PORT_SRV = 47911
ML_PORT  = 47913
ADMIN_TOK = "KRY_V11_VERIFY_ADMIN"
TMP_DIR  = ROOT / "ml" / "_tmp_v11_verify"


def run_cli(args: list[str], timeout: int = 45) -> tuple[int, str]:
    p = subprocess.run(
        [str(CLI)] + args,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def vline(txt: str) -> str:
    for ln in txt.splitlines():
        if "Server Verdict:" in ln:
            return ln.strip()
    return "<no-verdict>"


def main() -> int:
    if TMP_DIR.exists():
        shutil.rmtree(TMP_DIR, ignore_errors=True)
    TMP_DIR.mkdir(parents=True, exist_ok=True)
    db_path = TMP_DIR / "v11_db.txt"

    run_cli(["--purge-tracers"])

    results = []

    def check(name: str, ok: bool, detail: str):
        results.append((name, ok, detail))
        print(f"{'[PASS]' if ok else '[FAIL]'} {name}: {detail}", flush=True)

    # 1. Real Bare-Metal Host Audit (verifies actual D3D11 GPU PUF, Core Matrix, SMBIOS/ACPI, TPM2_GetCapability, Dhcpv6DUID, DriverStore!)
    rc_loc, out_loc = run_cli([])
    v11_lines = [ln.strip() for ln in out_loc.splitlines() if "11.0" in ln or "TRUST SCORE" in ln]
    ok_host = (
        rc_loc == 0
        and "Silicon Abyss 11.0" in out_loc
        and "D3D11_GPU_PUF=ON" in out_loc
        and "Contra11=0(NONE)" in out_loc
        and "GREEN (High Trust)" in out_loc
    )
    check("1_LiveHost_BareMetal_SiliconAbyss_ZeroFP", ok_host, " | ".join(v11_lines))

    sc_log = open(TMP_DIR / "sidecar.log", "w", encoding="utf-8")
    srv_log = open(TMP_DIR / "server.log", "w", encoding="utf-8")
    sc_proc = subprocess.Popen([sys.executable, str(SIDECAR), "--port", str(ML_PORT)], stdout=sc_log, stderr=subprocess.STDOUT)
    time.sleep(4.5)
    srv_proc = subprocess.Popen(
        [str(SRV), "--port", str(PORT_SRV), "--db", str(db_path), "--admin-token", ADMIN_TOK,
         "--ml-sidecar-port", str(ML_PORT), "--hwid-ban-cooldown-days", "60"],
        stdout=srv_log, stderr=subprocess.STDOUT,
    )
    time.sleep(1.5)

    try:
        base = ["--live", "--consent", "--host", "127.0.0.1", "--port", str(PORT_SRV), "--seconds", "1"]

        # 2. Clean Baseline + Permanent Dossier has siliconAbyssV11
        rc, out = run_cli(base + ["--account", "V11CleanPlayer"])
        dos_path = Path(str(db_path) + ".dossiers.jsonl")
        has_v11_dos = False
        if dos_path.exists():
            txt = dos_path.read_text(encoding="utf-8", errors="replace").splitlines()
            if txt:
                obj = json.loads(txt[-1])
                has_v11_dos = ("siliconAbyssV11" in obj and obj["siliconAbyssV11"].get("gpuPuf", "none") != "none")
        check("2_CleanBaseline_Allow_And_V11DossierPersisted",
              (rc == 0 and "VERDICT ALLOW TIER-1" in out and has_v11_dos),
              f"rc={rc}, hasV11Dossier={has_v11_dos} | {vline(out)}")

        # 3. Deterministic Contradiction: Dhcpv6DUID Baked-In Factory MAC vs Spoofed NIC MAC
        rc, out = run_cli(base + ["--account", "V11Dhcpv6Spoofer", "--sim-v11", "dhcpv6_mac_spoof"])
        check("3_Contra_Dhcpv6DuidMacSpoof_GateNoBan",
              (rc == 5 and "VERDICT GATE_DISABLE_SPOOFER" in out and "DHCPV6_DUID_MAC_SPOOF" in out),
              f"rc={rc} | {vline(out)}")

        # 4. Deterministic Contradiction: PCIe FirstInstallDate Device-Birth Temporal Skew
        rc, out = run_cli(base + ["--account", "V11BirthSkewSpoofer", "--sim-v11", "device_birth_skew"])
        check("4_Contra_DeviceBirthTemporalSkew_GateNoBan",
              (rc == 5 and "VERDICT GATE_DISABLE_SPOOFER" in out and "DEVICE_BIRTH_TEMPORAL_SKEW" in out),
              f"rc={rc} | {vline(out)}")

        # 5. Deterministic Contradiction: 7-Way OS Chronology Cleaner Impossibility
        rc, out = run_cli(base + ["--account", "V11OsCleaner", "--sim-v11", "os_7way_cleaner"])
        check("5_Contra_Os7WayChronologyCleaner_GateNoBan",
              (rc == 5 and "VERDICT GATE_DISABLE_SPOOFER" in out and "OS_7WAY_CHRONOLOGY_IMPOSSIBLE" in out),
              f"rc={rc} | {vline(out)}")

        # 6. Seed Confirmed Banned Cheater
        rc, out = run_cli(base + ["--account", "V11BannedCheater", "--sim-forge-proof"])
        check("6_SeedBannedCheater_V11Baseline",
              (rc == 2 and "VERDICT BAN TIER-3" in out),
              f"rc={rc} | {vline(out)}")

        # Purge local tracers so tests 7-9 prove pure HWID/Silicon Abyss behavior without local tracer hits
        run_cli(["--purge-tracers"])

        # 7. Zero-FP Hard Negative #1: Identical Retail Twin PC (same mobo/CPU/GPU/BIOS/TPM model!)
        #    Note: loopback 127.0.0.1 shares /24 with test #6 (subnetBans=1 -> trust 81), so verify strict ALLOW + 0 ReID + 0 honeypot!
        rc, out = run_cli(base + ["--account", "V11InnocentTwinModel", "--sim-v11", "twin_same_model_fp"])
        check("7_ZeroFP_IdenticalRetailTwinPC_Allow",
              (rc == 0 and "VERDICT ALLOW" in out and "SIAMESE_REID" not in out and "adaptiveHoney=0" in out),
              f"rc={rc} | {vline(out)}")

        # 8. Zero-FP Hard Negative #2: Secondhand Used GPU Buyer (shares exact GPU die PUF!)
        rc, out = run_cli(base + ["--account", "V11InnocentUsedGpuBuyer", "--sim-v11", "secondhand_gpu_only_fp"])
        check("8_ZeroFP_SecondhandUsedGpuBuyer_Allow",
              (rc == 0 and "VERDICT ALLOW" in out and "SIAMESE_REID" not in out and "adaptiveHoney=0" in out),
              f"rc={rc} | {vline(out)}")

        # 9. ULTIMATE BOSS: Tier-0 Spoofer (100% classic HWIDs spoofed, 0/14 tracers) + FULL CLEAN WINDOWS REINSTALL!
        #    Only Stratum 0/1/2 bare-metal Silicon Abyss survives -> MUST be caught by 64-d KryReIdSiameseV11 -> BAN TIER-3!
        rc, out = run_cli(base + ["--account", "V11Tier0FullReinstallEvader", "--sim-v11", "tier0_full_reinstall_reid"])
        check("9_Tier0Spoofer_FullWindowsReinstall_CaughtBySiliconAbyss64d",
              (rc == 2 and "VERDICT BAN TIER-3" in out and "SIAMESE_REID" in out),
              f"rc={rc} | {vline(out)}")

    finally:
        try:
            run_cli(["--shutdown-server", "--host", "127.0.0.1", "--port", str(PORT_SRV), "--admin-token", ADMIN_TOK], timeout=5)
        except Exception:
            pass
        for p in (srv_proc, sc_proc):
            try:
                p.terminate()
                p.wait(timeout=3)
            except Exception:
                p.kill()
        sc_log.close()
        srv_log.close()

        run_cli(["--purge-tracers"])
        rc_scan, out_scan = run_cli(["--scan-tracers"])
        check("10_HostHygiene_ZeroTracers", (rc_scan == 0 and "Found=0/14" in out_scan and "RecoveredToken=<none>" in out_scan), out_scan.strip())
        try:
            for ln in (TMP_DIR / "sidecar.log").read_text(encoding="utf-8", errors="replace").splitlines():
                if "SIDECAR-11.0" in ln:
                    print(f"  [SIDECAR] {ln}", flush=True)
            for ln in (TMP_DIR / "server.log").read_text(encoding="utf-8", errors="replace").splitlines():
                if "SIAMESE-REID-22M" in ln or "SILICON_ABYSS_V11" in ln:
                    print(f"  [SERVER]  {ln}", flush=True)
        except Exception:
            pass
        shutil.rmtree(TMP_DIR, ignore_errors=True)

    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print(f"\n=== KRY ANTI-SPOOFING 11.0 SILICON ABYSS SUMMARY: {passed}/{total} PASSED ===", flush=True)
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
