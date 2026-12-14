"""
KRY Anti-Spoofing 7.0 "Apex Predator" — Live End-to-End Verification Suite
==========================================================================
Tests:
  1) Clean Win11 Bare-Metal Host -> ALLOW (rc=0, Zero-FP on DMA/Cloud/Paleo!)
  2) Raw Xilinx PCIe FPGA DMA Card (VEN_10EE + FT601) -> GATE_REMEDIATE (rc=4, UNPLUG_PCIE_DMA_FPGA_BRIDGE, NO false ban!)
  3) Flashed Cloned-Firmware Intel AX210 DMA Ghost + FT601 + Yellow-Bang PCIe -> GATE_REMEDIATE (rc=4)
  4) Cloud PC: Shadow PC / NVIDIA GRID vGPU -> GATE_EXIT_CLOUD_PC (rc=7, explicit Cloud PC exit msg, NO ban!)
  5) Cloud PC: Active RDP Remote Session -> GATE_EXIT_CLOUD_PC (rc=7, NO ban!)
  6) Spoofer-Loader Paleontology: Deleted kdmapper.exe + amidewinx64.exe Ghost -> GATE_DISABLE_SPOOFER (rc=5, KRYINC-* receipt, NO ban!)
  7) Anti-Forensic Cleaner Wipe: MuiCache+CompatStore+UserAssist=0 -> GATE_DISABLE_SPOOFER (rc=5, NO ban!)
  8) Zero-FP Control: Developer with Arduino USB-UART bridge only -> ALLOW (rc=0)
  9) Zero-FP Control: Player with Parsec installed on local PC (real EDID + audio jacks) -> ALLOW (rc=0)
 10) Host Hygiene Check -> Found=0/14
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

SRV_PORT = 47870
ML_PORT = 47871
ADMIN_TOK = "KRY_V7_VERIFY_ADMIN"
TMP_DIR = ROOT / "ml" / "_tmp_v7_verify"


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
    db_path = TMP_DIR / "v7_db.txt"
    inc_path = TMP_DIR / "v7_incidents.jsonl"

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

        rc, out = run_cli(base + ["--account", "CleanHostV7"])
        check("1_CleanHost_ZeroFP_AllV7", (rc == 0 and "VERDICT ALLOW TIER-1" in out), f"rc={rc}")

        rc, out = run_cli(base + ["--account", "DmaXilinxFpga", "--sim-v7", "dma_xilinx_fpga"])
        check("2_AntiDMA_XilinxFPGA_Gate", (rc == 4 and "VERDICT GATE_REMEDIATE" in out and "UNPLUG_PCIE_DMA_FPGA_BRIDGE" in out), f"rc={rc}")

        rc, out = run_cli(base + ["--account", "DmaFlashedGhost", "--sim-v7", "dma_flashed_ft601_ghost"])
        check("3_AntiDMA_FlashedClonedFW_FT601", (rc == 4 and "VERDICT GATE_REMEDIATE" in out and "CLONED_PCIE_DUPLICATE_GHOST" in out), f"rc={rc}")

        rc, out = run_cli(base + ["--account", "CloudShadowPc", "--sim-v7", "cloud_geforce_shadow"])
        check("4_AntiCloudPC_ShadowVgpu_ExitGate", (rc == 7 and "VERDICT GATE_EXIT_CLOUD_PC" in out and "SHADOW_PC" in out and "Cloud PC / remote desktop session detected" in out), f"rc={rc}")

        rc, out = run_cli(base + ["--account", "CloudRdpSession", "--sim-v7", "cloud_rdp_session"])
        check("5_AntiCloudPC_ActiveRDP_ExitGate", (rc == 7 and "VERDICT GATE_EXIT_CLOUD_PC" in out and "RDP_REMOTE" in out), f"rc={rc}")

        rc, out = run_cli(base + ["--account", "DeletedKdmapperGhost", "--sim-v7", "loader_kdmapper_ghost"])
        check("6_LoaderPaleo_DeletedKdmapper_Gate", (rc == 5 and "VERDICT GATE_DISABLE_SPOOFER" in out and "SPOOFER_LOADER_PALEONTOLOGY" in out), f"rc={rc}")

        rc, out = run_cli(base + ["--account", "WipedExecHistoryCleaner", "--sim-v7", "loader_paleo_wiped"])
        check("7_LoaderPaleo_WipedCaches_Gate", (rc == 5 and "VERDICT GATE_DISABLE_SPOOFER" in out and "PALEO_EXEC_HISTORY_WIPED" in out), f"rc={rc}")

        rc, out = run_cli(base + ["--account", "DevWithArduinoOnly", "--sim-v7", "fp_arduino_dev_only"])
        check("8_ZeroFP_ArduinoDev_Allow", (rc == 0 and "VERDICT ALLOW" in out), f"rc={rc}")

        rc, out = run_cli(base + ["--account", "PlayerWithParsecLocal", "--sim-v7", "fp_parsec_local_monitor"])
        check("9_ZeroFP_ParsecLocalMonitor_Allow", (rc == 0 and "VERDICT ALLOW" in out), f"rc={rc}")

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
        check("10_HostHygiene_ZeroTracers", (rc_scan == 0 and "Found=0/14" in out_scan and "RecoveredToken=<none>" in out_scan), out_scan.strip())
        try:
            slog = (TMP_DIR / "server.log").read_text(encoding="utf-8", errors="replace")
            for ln in slog.splitlines():
                if any(k in ln for k in ("GATE-EXIT-CLOUD-PC", "GATE-DMA-NO-BAN", "SPOOFER_LOADER_PALEONTOLOGY")):
                    print("  [SRV-LOG]", ln, flush=True)
        except Exception:
            pass
        shutil.rmtree(TMP_DIR, ignore_errors=True)

    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print(f"\n=== KRY ANTI-SPOOFING 7.0 APEX PREDATOR SUMMARY: {passed}/{total} PASSED ===", flush=True)
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
