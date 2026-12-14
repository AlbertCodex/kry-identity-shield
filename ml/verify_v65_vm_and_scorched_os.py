"""
KRY Anti-Spoofing 6.5 — Live End-to-End Verification Suite
==========================================================
Tests:
  1) Clean Win11 Bare-Metal VBS/WSL2 Root Partition Host -> ALLOW (rc=0, Zero-FP!)
  2) Guest VM: VMware -> GATE_EXIT_VM (rc=6, "Please exit the virtual machine", NO ban!)
  3) Guest VM: VirtualBox -> GATE_EXIT_VM (rc=6, NO ban!)
  4) Guest VM: Hyper-V Guest VM -> GATE_EXIT_VM (rc=6, separated from Win11 VBS Host!)
  5) Guest VM: Stealth GPU-Passthrough KVM -> GATE_EXIT_VM (rc=6, NO ban!)
  6) Banned Cheater -> Plants 14/14 self-healing tracers -> partial wipe (delete 12/14) -> self-heals & bans!
  7) THERMONUCLEAR Tier-0 UEFI/Bootkit Spoofer (100% HWID spoofed + 0/14 tracers, SAME Windows OS)
     -> CASCADE_OS_RESIDUAL_BAN (rc=2, FORCES FULL WINDOWS REINSTALL + Day-0 Cooldown Reset!)
  8) Unlinked PC with Partial OS Cleaner -> GATE_DISABLE_SPOOFER (rc=5, KRYINC-* receipt, NO false ban!)
  9) Zero-FP Control: Cybercafe Twin PC -> ALLOW (rc=0)
 10) Zero-FP Control: Secondhand Banned GPU Buyer -> ALLOW (rc=0)
 11) Final Hygiene: --purge-tracers -> Found=0/14
"""

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "x64" / "Release" / "KRY_AntiSpoof_CLI.exe"
SRV = ROOT / "x64" / "Release" / "KRY_IdentityServer.exe"
SIDECAR = ROOT / "ml" / "kry_antispoof_sidecar.py"
SANDBOX = ROOT / "x64" / "Release" / "tracer_sandbox"

SRV_PORT = 47865
ML_PORT = 47866
ADMIN_TOK = "KRY_V65_VERIFY_ADMIN"
TMP_DIR = ROOT / "ml" / "_tmp_v65_verify"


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
    db_path = TMP_DIR / "v65_db.txt"
    inc_path = TMP_DIR / "v65_incidents.jsonl"

    # Ensure spotless starting state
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
        tag = "[PASS]" if ok else "[FAIL]"
        print(f"{tag} {name}: {detail}", flush=True)

    try:
        base = ["--live", "--consent", "--host", "127.0.0.1", "--port", str(SRV_PORT), "--seconds", "2"]

        # 1. Clean Win11 Bare-Metal VBS/WSL2 Host
        rc, out = run_cli(base + ["--account", "CleanWin11Host"])
        ok = (rc == 0 and "VERDICT ALLOW TIER-1" in out)
        check("1_CleanWin11VbsHost_ZeroFP", ok, f"rc={rc}")

        # 2. Guest VM: VMware
        rc, out = run_cli(base + ["--account", "VmGuest_VMware", "--sim-v65", "vm_vmware"])
        ok = (rc == 6 and "VERDICT GATE_EXIT_VM" in out and "VMWARE" in out and "Please exit the virtual machine" in out)
        check("2_GuestVM_VMware_ExitGate", ok, f"rc={rc}, hasExitMsg={'Please exit the virtual machine' in out}")

        # 3. Guest VM: VirtualBox
        rc, out = run_cli(base + ["--account", "VmGuest_VBox", "--sim-v65", "vm_virtualbox"])
        ok = (rc == 6 and "VERDICT GATE_EXIT_VM" in out and "VIRTUALBOX" in out)
        check("3_GuestVM_VirtualBox_ExitGate", ok, f"rc={rc}")

        # 4. Guest VM: Hyper-V Guest (proves separation from Test 1 Win11 VBS Root Partition!)
        rc, out = run_cli(base + ["--account", "VmGuest_HyperV", "--sim-v65", "vm_hyperv_guest"])
        ok = (rc == 6 and "VERDICT GATE_EXIT_VM" in out and "HYPERV_GUEST" in out)
        check("4_GuestVM_HyperVGuest_ExitGate", ok, f"rc={rc}")

        # 5. Guest VM: Stealth GPU-Passthrough KVM/VFIO
        rc, out = run_cli(base + ["--account", "VmGuest_StealthKVM", "--sim-v65", "vm_kvm_stealth_passthrough"])
        ok = (rc == 6 and "VERDICT GATE_EXIT_VM" in out and "STEALTH_KVM_PASSTHROUGH" in out)
        check("5_GuestVM_StealthKVM_Passthrough", ok, f"rc={rc}")

        # 6. Seed Banned Cheater -> Plants 14/14 Self-Healing Tracers -> Wipe 12/14 -> Self-Heal & Ban!
        rc, out = run_cli(base + ["--account", "BannedCheaterV65", "--sim-forge-proof"])
        planted14 = ("Planted 14/14 Self-Healing Post-Ban Tracers" in out)
        check("6a_SeedBanned_Plant14Tracers", (rc == 2 and planted14), f"rc={rc}, planted14={planted14}")

        # Delete ALL files inside tracer_sandbox EXCEPT DiagMeta\desktop_state.ini (leaving CredVault + 1 file = 2/14!)
        if SANDBOX.exists():
            for child in list(SANDBOX.iterdir()):
                if child.name.lower() != "diagmeta":
                    if child.is_dir():
                        for root, dirs, files in os.walk(child):
                            for fn in files:
                                fp = Path(root) / fn
                                subprocess.run(["attrib", "-h", "-s", "-r", str(fp)], capture_output=True)
                        shutil.rmtree(child, ignore_errors=True)
                    else:
                        child.unlink(missing_ok=True)

        rc, out = run_cli(base + ["--account", "AltAfterPartialWipe"])
        healed = ("Self-Healed=" in out and "POST_BAN_TRACER_RESIDUAL_EVASION" in out)
        check("6b_SelfHeal14Tracers_AfterPartialWipe", (rc == 2 and healed), f"rc={rc}, healed={healed}")

        # 7. THERMONUCLEAR Tier-0 UEFI/Bootkit Spoofer (100% HWIDs spoofed + 0/14 tracers, SAME Windows OS!)
        run_cli(["--purge-tracers"])
        rc, out = run_cli(base + ["--account", "Tier0Spoofer_NoReinstall", "--sim-v65", "tier0_spoofer_same_os"])
        os_ban = ("CASCADE_OS_RESIDUAL_BAN" in out and "TIER0_SPOOFER_OS_NOT_REINSTALLED" in out)
        replanted14 = ("Planted 14/14" in out)
        check("7_Tier0Spoofer_SameOS_ForcesReinstall", (rc == 2 and os_ban and replanted14),
              f"rc={rc}, os_ban={os_ban}, replanted14={replanted14}")

        # 8. Unlinked PC with Partial OS Cleaner -> GATE_DISABLE_SPOOFER (rc=5, NO FALSE BAN!)
        run_cli(["--purge-tracers"])
        rc, out = run_cli(base + ["--account", "UnlinkedPartialCleaner", "--sim-v65", "tier0_partial_os_cleaner"])
        cleaner_gate = ("VERDICT GATE_DISABLE_SPOOFER" in out and "PARTIAL_OS_CLEANER_CONTRADICTION" in out)
        check("8_UnlinkedPartialOsCleaner_NoBanGate", (rc == 5 and cleaner_gate), f"rc={rc}, gate={cleaner_gate}")

        # 9. Zero-FP Control: Cybercafe Twin PC
        run_cli(["--purge-tracers"])
        rc, out = run_cli(base + ["--account", "InnocentCafeTwin", "--sim-reid", "diff_twin_cafe"])
        check("9_ZeroFP_CybercafeTwin_Allow", (rc == 0 and "VERDICT ALLOW" in out), f"rc={rc}")

        # 10. Zero-FP Control: Secondhand Banned GPU Buyer
        run_cli(["--purge-tracers"])
        rc, out = run_cli(base + ["--account", "SecondhandGpuBuyer", "--sim-reid", "diff_secondhand_gpu"])
        check("10_ZeroFP_SecondhandGpu_Allow", (rc == 0 and "VERDICT ALLOW" in out), f"rc={rc}")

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

        # Final Host Hygiene: purge all tracers and verify 0/14
        run_cli(["--purge-tracers"])
        rc_scan, out_scan = run_cli(["--scan-tracers"])
        clean_host = ("Found=0/14" in out_scan and "RecoveredToken=<none>" in out_scan)
        check("11_HostHygiene_ZeroTracers", (rc_scan == 0 and clean_host), out_scan.strip())
        # Print key Scorched-OS / VM lines from server log before cleanup
        try:
            slog = (TMP_DIR / "server.log").read_text(encoding="utf-8", errors="replace")
            for ln in slog.splitlines():
                if any(k in ln for k in ("GATE-EXIT-VM", "SCORCHED-OS 6.5", "POST-BAN TRACER", "PARTIAL_OS_CLEANER")):
                    print("  [SRV-LOG]", ln, flush=True)
        except Exception:
            pass
        shutil.rmtree(TMP_DIR, ignore_errors=True)

    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print(f"\n=== KRY ANTI-SPOOFING 6.5 VERIFICATION SUMMARY: {passed}/{total} PASSED ===", flush=True)
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
