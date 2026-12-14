"""
KRY Anti-Spoofing 7.5 "Quantum Bus & Network Physics" - Live E2E Verification Suite
===================================================================================
Tests:
  1) Clean Bare-Metal Win11 Host -> ALLOW TIER-1 (rc=0, Tripwire=0/4, BusSnoop=NO, Zero-FP!)
  2) Seed Banned Cheater -> Captures physical under-VPN RouterSilicon in DB (rc=2)
  3) Untouched Private Page Memory Tripwire Hit (External RPM / MmCopyVirtualMemory)
     -> DETERMINISTIC BAN (rc=2, EXTERNAL_MEMORY_TRIPWIRE_HIT)
  4) Active CLFLUSH/PCIe Bus-Contention Snoop Anomaly -> SHADOW_WATCH + Adaptive Honeypot (rc=0, NO false ban!)
  5) Brand-New PC Behind Active WireGuard VPN (MTU=1420) on SAME Banned Home Router
     -> VPN_ROUTER_UNDERLAY_SHADOW_WATCH + Adaptive Honeypot (rc=0, NO false ban on family/cafe!)
  6) Zero-FP Control: Clean Player on Active WireGuard VPN (MTU=1420) + Clean Router
     -> ALLOW TIER-1 (rc=0, NO quarantine!)
  7) Host Hygiene Check -> Found=0/14
"""

import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "x64" / "Release" / "KRY_AntiSpoof_CLI.exe"
SRV = ROOT / "x64" / "Release" / "KRY_IdentityServer.exe"
SIDECAR = ROOT / "ml" / "kry_antispoof_sidecar.py"

SRV_PORT = 47875
ML_PORT = 47876
ADMIN_TOK = "KRY_V75_VERIFY_ADMIN"
TMP_DIR = ROOT / "ml" / "_tmp_v75_verify"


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


def main() -> int:
    if TMP_DIR.exists():
        shutil.rmtree(TMP_DIR, ignore_errors=True)
    TMP_DIR.mkdir(parents=True, exist_ok=True)
    db_path = TMP_DIR / "v75_db.txt"
    inc_path = TMP_DIR / "v75_incidents.jsonl"

    run_cli(["--purge-tracers"])

    sidecar_log = open(TMP_DIR / "sidecar.log", "w", encoding="utf-8")
    srv_log = open(TMP_DIR / "server.log", "w", encoding="utf-8")

    sidecar_proc = subprocess.Popen(
        [sys.executable, str(SIDECAR), "--port", str(ML_PORT)],
        stdout=sidecar_log,
        stderr=subprocess.STDOUT,
    )
    time.sleep(2.5)

    srv_proc = subprocess.Popen(
        [
            str(SRV),
            "--port", str(SRV_PORT),
            "--db", str(db_path),
            "--incident-log", str(inc_path),
            "--admin-token", ADMIN_TOK,
            "--ml-sidecar-port", str(ML_PORT),
        ],
        stdout=srv_log,
        stderr=subprocess.STDOUT,
    )
    time.sleep(1.5)

    results = []

    def check(name: str, ok: bool, detail: str):
        results.append((name, ok, detail))
        print(f"{'[PASS]' if ok else '[FAIL]'} {name}: {detail}", flush=True)

    try:
        base = ["--live", "--consent", "--host", "127.0.0.1", "--port", str(SRV_PORT), "--seconds", "2"]

        rc, out = run_cli(base + ["--account", "CleanHostV75"])
        check("1_CleanHost_ZeroFP_BusAndNet", (rc == 0 and "VERDICT ALLOW TIER-1" in out), f"rc={rc}")

        # Test clean WireGuard VPN user BEFORE any localhost subnet ban -> MUST get clean ALLOW TIER-1!
        rc, out = run_cli(base + ["--account", "CleanPlayerOnWireGuardVpn", "--sim-v75", "clean_vpn_new_router_fp"])
        check("2_ZeroFP_CleanWireGuardVpn_AllowTier1",
              (rc == 0 and "VERDICT ALLOW TIER-1" in out and "VPN_ROUTER_UNDERLAY_SHADOW_WATCH" not in out), f"rc={rc}")

        # Seed banned cheater so RouterSilicon is recorded in banned DB
        rc, out = run_cli(base + ["--account", "BannedCheaterV75", "--sim-forge-proof"])
        check("3_SeedBannedCheater_RecordRouterSil", (rc == 2 and "VERDICT BAN" in out), f"rc={rc}")

        # Purge tracers before testing Tripwire, BusSnoop, and VPN Router Underlay
        run_cli(["--purge-tracers"])
        rc, out = run_cli(base + ["--account", "ExternalMemScraper", "--sim-v75", "mem_tripwire_hit"])
        check("4_MemoryTripwire_ExternalReader_Ban", (rc == 2 and "EXTERNAL_MEMORY_TRIPWIRE_HIT" in out), f"rc={rc}")

        run_cli(["--purge-tracers"])
        rc, out = run_cli(base + ["--account", "DmaBusSnoopSuspect", "--sim-v75", "dma_bus_snoop_shadow"])
        check("5_ActiveDmaBusSnoop_ShadowWatch_NoBan",
              (rc == 0 and "DMA_BUS_SNOOP_SHADOW_WATCH" in out and "adaptiveHoney=1" in out), f"rc={rc}")

        run_cli(["--purge-tracers"])
        rc, out = run_cli(base + ["--account", "NewPcBehindVpnSameRouter", "--sim-v75", "vpn_underlay_banned_router"])
        check("6_VpnUnderlay_SameBannedRouter_ShadowWatch",
              (rc == 0 and "VPN_ROUTER_UNDERLAY_SHADOW_WATCH" in out and "adaptiveHoney=1" in out), f"rc={rc}")

    finally:
        try:
            run_cli(["--shutdown-server", "--host", "127.0.0.1", "--port", str(SRV_PORT), "--admin-token", ADMIN_TOK], timeout=5)
        except Exception:
            pass
        try:
            srv_proc.wait(timeout=3)
        except Exception:
            srv_proc.kill()
        try:
            sidecar_proc.terminate()
            sidecar_proc.wait(timeout=3)
        except Exception:
            sidecar_proc.kill()
        try:
            srv_log.close()
            sidecar_log.close()
        except Exception:
            pass

        run_cli(["--purge-tracers"])
        rc_scan, out_scan = run_cli(["--scan-tracers"])
        check("7_HostHygiene_ZeroTracers", (rc_scan == 0 and "Found=0/14" in out_scan and "RecoveredToken=<none>" in out_scan), out_scan.strip())
        try:
            slog = (TMP_DIR / "server.log").read_text(encoding="utf-8", errors="replace")
            for ln in slog.splitlines():
                if any(k in ln for k in ("EXTERNAL MEMORY TRIPWIRE", "QUANTUM-BUS-7.5", "NET-PHYSICS-7.5")):
                    print("  [SRV-LOG]", ln, flush=True)
        except Exception:
            pass
        shutil.rmtree(TMP_DIR, ignore_errors=True)

    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print(f"\n=== KRY ANTI-SPOOFING 7.5 QUANTUM BUS & NET PHYSICS SUMMARY: {passed}/{total} PASSED ===", flush=True)
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
