"""
KRY Anti-Spoofing 12.0 "Hardware Atlas & Titan V12" - Live E2E Verification Suite
=================================================================================
Tests ALL v12.0 Ring-3 Hardware Atlas detectors + 34.4M SwiGLU KryTitanSpoofNetV12
inside the 8-Model (~101.73M params) CUDA Sidecar against live C++ binaries:
  1) Live Host PC Bare-Metal Audit: 0/12 API Inline Hooks, Real BoardOEM=Gigabyte,
     SSD Grammar CLEAN, NIC OUI OK, Contra12=0(NONE), GREEN (High Trust)
  2) Clean Baseline Player -> ALLOW TIER-1 + hardwareAtlasV12 in dossier
  3) Zero-FP Hard Benign #1: Gigabyte/MSI/ASRock DIY SMBIOS Quirk + Win11 VBS + WireGuard VPN -> ALLOW TIER-1!
  4) Zero-FP Hard Benign #2: Legitimate GPU/SSD Upgrade (420d DeviceBirthSkew, 0 contradictions) -> ALLOW TIER-1!
  5) Ring-3 HWID API Inline Hook (MinHook/Detours on GetSystemFirmwareTable/DeviceIoControl) -> GATE_DISABLE_SPOOFER
  6) AMIDEWIN / EFI Cross-Vendor OEM Conflict (PCIe SUBSYS Gigabyte != SMBIOS ASUS) -> GATE_DISABLE_SPOOFER
  7) Tier-1 OEM (Dell/HP/Lenovo) Wiped Blank DMI Spoof -> GATE_DISABLE_SPOOFER
  8) SSD Vendor Serial Grammar Violation -> GATE_DISABLE_SPOOFER
  9) Pure ML Subtle Pro Stealth Spoofer (0 explicit C++ flags -> caught by 34.4M KryTitanSpoofNetV12!) -> GATE_DISABLE_SPOOFER
 10) Pure Unseen Zero-Day MAE-OOD Combo (never in training!) -> TITAN_V12_ZERODAY_OOD + adaptiveHoney=1 (NO FALSE BAN!)
 11) Host Hygiene Check -> Found=0/14 | RecoveredToken=<none>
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

PORT_SRV = 47921
ML_PORT  = 47923
ADMIN_TOK = "KRY_V12_VERIFY_ADMIN"
TMP_DIR  = ROOT / "ml" / "_tmp_v12_verify"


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
    db_path = TMP_DIR / "v12_db.txt"

    run_cli(["--purge-tracers"])
    results = []

    def check(name: str, ok: bool, detail: str):
        results.append((name, ok, detail))
        print(f"{'[PASS]' if ok else '[FAIL]'} {name}: {detail}", flush=True)

    # 1. Real Host PC Hardware Atlas v12.0 Audit
    rc_loc, out_loc = run_cli([])
    v12_lines = [ln.strip() for ln in out_loc.splitlines() if "Hardware Atlas 12.0" in ln or "TRUST SCORE" in ln]
    ok_host = (
        rc_loc == 0
        and "Hardware Atlas 12.0" in out_loc
        and "ApiHooks=0/" in out_loc
        and "BoardOEM=Gigabyte" in out_loc
        and "SsdGram=CLEAN" in out_loc
        and "Contra12=0(NONE)" in out_loc
        and "GREEN (High Trust)" in out_loc
    )
    check("1_LiveHost_HardwareAtlasV12_ZeroFP", ok_host, " | ".join(v12_lines))

    sc_log = open(TMP_DIR / "sidecar.log", "w", encoding="utf-8")
    srv_log = open(TMP_DIR / "server.log", "w", encoding="utf-8")
    sc_proc = subprocess.Popen([sys.executable, str(SIDECAR), "--port", str(ML_PORT)], stdout=sc_log, stderr=subprocess.STDOUT)
    time.sleep(5.5)
    srv_proc = subprocess.Popen(
        [str(SRV), "--port", str(PORT_SRV), "--db", str(db_path), "--admin-token", ADMIN_TOK,
         "--ml-sidecar-port", str(ML_PORT), "--hwid-ban-cooldown-days", "60"],
        stdout=srv_log, stderr=subprocess.STDOUT,
    )
    time.sleep(1.5)

    try:
        base = ["--live", "--consent", "--host", "127.0.0.1", "--port", str(PORT_SRV), "--seconds", "1"]

        # 2. Clean Baseline Player
        rc, out = run_cli(base + ["--account", "V12CleanHost"])
        check("2_CleanBaseline_TitanV12_Allow",
              (rc == 0 and "VERDICT ALLOW TIER-1" in out),
              f"rc={rc} | {vline(out)}")

        # 3. Zero-FP Hard Benign #1: Gigabyte/MSI DIY SMBIOS Quirk + Win11 VBS + WireGuard VPN
        rc, out = run_cli(base + ["--account", "V12BenignOemQuirk", "--sim-v12", "benign_gigabyte_quirk_fp"])
        check("3_ZeroFP_BenignDiyOemQuirk_Vbs_Vpn_Allow",
              (rc == 0 and "VERDICT ALLOW TIER-1" in out),
              f"rc={rc} | {vline(out)}")

        # 4. Zero-FP Hard Benign #2: Legitimate GPU/SSD Upgrade (420d DeviceBirthSkew, 0 contradictions)
        rc, out = run_cli(base + ["--account", "V12BenignUpgrade", "--sim-v12", "benign_upgrade_skew_fp"])
        check("4_ZeroFP_LegitGpuSsdUpgradeSkew_Allow",
              (rc == 0 and "VERDICT ALLOW TIER-1" in out),
              f"rc={rc} | {vline(out)}")

        # 5. Ring-3 HWID API Inline Hook (MinHook/Detours)
        rc, out = run_cli(base + ["--account", "V12ApiHookSpoofer", "--sim-v12", "api_inline_hook"])
        check("5_Ring3_ApiInlineHook_Gate",
              (rc == 5 and "VERDICT GATE_DISABLE_SPOOFER" in out and "RING3_HWID_API_INLINE_HOOK" in out),
              f"rc={rc} | {vline(out)}")

        # 6. AMIDEWIN / EFI Cross-Vendor OEM Conflict
        rc, out = run_cli(base + ["--account", "V12OemConflictSpoofer", "--sim-v12", "oem_subsys_conflict"])
        check("6_OemSubsysVsSmbiosConflict_Gate",
              (rc == 5 and "VERDICT GATE_DISABLE_SPOOFER" in out and "OEM_SUBSYS_VS_SMBIOS_CONFLICT" in out),
              f"rc={rc} | {vline(out)}")

        # 7. Tier-1 OEM (Dell) Blank DMI Spoof
        rc, out = run_cli(base + ["--account", "V12Tier1BlankDmi", "--sim-v12", "tier1_oem_blank_dmi"])
        check("7_Tier1OemBlankDmiSpoof_Gate",
              (rc == 5 and "VERDICT GATE_DISABLE_SPOOFER" in out and "TIER1_OEM_BLANK_DMI_SPOOF" in out),
              f"rc={rc} | {vline(out)}")

        # 8. SSD Vendor Serial Grammar Violation
        rc, out = run_cli(base + ["--account", "V12SsdGrammarSpoofer", "--sim-v12", "ssd_grammar_fake"])
        check("8_SsdVendorSerialGrammar_Gate",
              (rc == 5 and "VERDICT GATE_DISABLE_SPOOFER" in out and "STORAGE_VENDOR_GRAMMAR_VIOLATION" in out),
              f"rc={rc} | {vline(out)}")

        # 9. Pure ML Catch: Subtle Pro Stealth Spoofer (0 explicit C++ contradiction flags -> 34.4M KryTitanSpoofNetV12!)
        rc, out = run_cli(base + ["--account", "V12SubtleProStealth", "--sim-v12", "subtle_stealth_combo"])
        check("9_PureML_TitanV12_34M_SubtleStealthCatch",
              (rc == 5 and "VERDICT GATE_DISABLE_SPOOFER" in out and "TITAN_V12_34M:" in out),
              f"rc={rc} | {vline(out)}")

        # 10. Pure Unseen Zero-Day MAE-OOD Catch -> TITAN_V12_ZERODAY_OOD Shadow Watch OR Titan Gate (NO FALSE BAN!)
        rc, out = run_cli(base + ["--account", "V12ZeroDayMutant", "--sim-v12", "zeroday_unseen_ood"])
        ok_zd = (
            (rc == 0 and "TITAN_V12_ZERODAY_OOD" in out and "adaptiveHoney=1" in out)
            or (rc == 5 and "TITAN_V12_34M:" in out)
        )
        check("10_UnseenZeroDay_TitanV12_MAE_OOD_Catch", ok_zd, f"rc={rc} | {vline(out)}")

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
        check("11_HostHygiene_ZeroTracers", (rc_scan == 0 and "Found=0/14" in out_scan and "RecoveredToken=<none>" in out_scan), out_scan.strip())
        try:
            for ln in (TMP_DIR / "sidecar.log").read_text(encoding="utf-8", errors="replace").splitlines():
                if "SIDECAR-12.0" in ln:
                    print(f"  [SIDECAR] {ln}", flush=True)
            for ln in (TMP_DIR / "server.log").read_text(encoding="utf-8", errors="replace").splitlines():
                if "TITAN-V12-34M" in ln or "HARDWARE_ATLAS_V12" in ln:
                    print(f"  [SERVER]  {ln}", flush=True)
        except Exception:
            pass
        shutil.rmtree(TMP_DIR, ignore_errors=True)

    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print(f"\n=== KRY ANTI-SPOOFING 12.0 HARDWARE ATLAS & TITAN V12 SUMMARY: {passed}/{total} PASSED ===", flush=True)
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
