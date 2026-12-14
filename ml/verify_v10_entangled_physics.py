"""
KRY Anti-Spoofing 10.0 "Entangled Identity Physics" - Live E2E Verification Suite
=================================================================================
Tests ALL 4 thermonuclear v10.0 breakthroughs against the live 7-Model (~67.3M params)
CUDA Sidecar + TWO independent Game Studios (Studio Alpha & Studio Beta with different
Q_tenant salts sharing ONLY the opt-in Blinded Federated Ban Oracle):
  1) Clean Baseline Player -> ALLOW TIER-1, entangle=GENUINE_COUPLED, reflex VERIFIED
  2) CLIP-Style KryEntangledNet: Stolen/Replayed KRYH on mismatched KRYM
     -> GATE_DISABLE_SPOOFER (ENTANGLEMENT_FORGERY:REPLAY_STOLEN_KRYH)
  3) Active Micro-Reflex Challenge: Replayed / Forged reflexSeed
     -> DETERMINISTIC BAN (ACTIVE_REFLEX_REPLAY_OR_SEED_FORGERY)
  4) Active Micro-Reflex Challenge: Sub-Human Triggerbot / GPU-Locked Loop (42ms, std=1.8ms)
     -> GATE_DISABLE_SPOOFER (ACTIVE_REFLEX_NON_HUMAN_LOOP)
  5) KRYH-Chronos 3-Timescale: Legitimate Gradual Skill Growth -> ALLOW TIER-1 (0% FP!)
  6) KRYH-Chronos 3-Timescale: Round-11 Rage-Toggle / Seat Swap on Same PC
     -> CHRONOS_RAGE_TOGGLE_OR_SEAT_SWAP + adaptiveHoney=1
  7) Blinded Federated Cross-Studio Threat Bridge:
     - Clean player in Studio Alpha NEVER leaks into federated oracle -> clean ALLOW TIER-1 in Studio Beta!
     - Confirmed banned cheater in Studio Alpha emits blinded KRYF-... token
     - Same cheater arrives in Studio Beta on a BRAND-NEW PC (0 local bans, 0/14 tracers, different Q_tenant!)
       -> FEDERATED_PRIOR_SHADOW_WATCH(KRYF-...) + adaptiveHoney=1 (NO blind auto-ban!)
  8) Host Hygiene Check -> Found=0/14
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

PORT_ALPHA = 47901
PORT_BETA  = 47902
ML_PORT    = 47903
ADMIN_TOK  = "KRY_V10_VERIFY_ADMIN"
TMP_DIR    = ROOT / "ml" / "_tmp_v10_verify"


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
    db_alpha = TMP_DIR / "studio_alpha.txt"
    db_beta  = TMP_DIR / "studio_beta.txt"
    fed_oracle = TMP_DIR / "federated_ban_oracle.jsonl"

    run_cli(["--purge-tracers"])

    sc_log = open(TMP_DIR / "sidecar.log", "w", encoding="utf-8")
    sa_log = open(TMP_DIR / "studio_alpha.log", "w", encoding="utf-8")
    sb_log = open(TMP_DIR / "studio_beta.log", "w", encoding="utf-8")

    sc_proc = subprocess.Popen([sys.executable, str(SIDECAR), "--port", str(ML_PORT)], stdout=sc_log, stderr=subprocess.STDOUT)
    time.sleep(4.0)

    srv_a = subprocess.Popen(
        [str(SRV), "--port", str(PORT_ALPHA), "--db", str(db_alpha), "--admin-token", ADMIN_TOK,
         "--ml-sidecar-port", str(ML_PORT), "--tenant-salt", "STUDIO_ALPHA_SECRET_Q_2026",
         "--federated-oracle", str(fed_oracle)],
        stdout=sa_log, stderr=subprocess.STDOUT,
    )
    srv_b = subprocess.Popen(
        [str(SRV), "--port", str(PORT_BETA), "--db", str(db_beta), "--admin-token", ADMIN_TOK,
         "--ml-sidecar-port", str(ML_PORT), "--tenant-salt", "STUDIO_BETA_UNRELATED_Q_2026",
         "--federated-oracle", str(fed_oracle)],
        stdout=sb_log, stderr=subprocess.STDOUT,
    )
    time.sleep(1.5)

    results = []

    def check(name: str, ok: bool, detail: str):
        results.append((name, ok, detail))
        print(f"{'[PASS]' if ok else '[FAIL]'} {name}: {detail}", flush=True)

    try:
        base_a = ["--live", "--consent", "--host", "127.0.0.1", "--port", str(PORT_ALPHA), "--seconds", "1"]
        base_b = ["--live", "--consent", "--host", "127.0.0.1", "--port", str(PORT_BETA), "--seconds", "1"]

        # 1. Clean Baseline Player in Studio Alpha -> NEVER leaks into federated oracle!
        rc, out = run_cli(base_a + ["--account", "ChronosMainV10"])
        fed_empty_after_clean = (not fed_oracle.exists()) or (fed_oracle.stat().st_size == 0)
        check("1_CleanBaseline_EntangledCoupled_ZeroFedLeak",
              (rc == 0 and "VERDICT ALLOW TIER-1" in out and "entangle=GENUINE_COUPLED" in out and fed_empty_after_clean),
              f"rc={rc}, fedEmpty={fed_empty_after_clean} | {vline(out)}")

        # 2. CLIP-Style KryEntangledNet: Stolen/Replayed KRYH injected onto mismatched KRYM
        rc, out = run_cli(base_a + ["--account", "StolenKryhReplay", "--sim-v10", "entangle_replay_forgery"])
        check("2_KryEntangledNet_StolenKryhForgery_Catch",
              (rc == 5 and "VERDICT GATE_DISABLE_SPOOFER" in out and "ENTANGLEMENT_FORGERY" in out),
              f"rc={rc} | {vline(out)}")

        # 3. Active Micro-Reflex Challenge: Sub-Human Triggerbot (42ms, std=1.8ms)
        rc, out = run_cli(base_a + ["--account", "TriggerbotReflex", "--sim-v10", "reflex_subhuman_triggerbot"])
        check("3_ActiveReflex_SubHumanTriggerbot_Gate",
              (rc == 5 and "VERDICT GATE_DISABLE_SPOOFER" in out and "ACTIVE_REFLEX_NON_HUMAN_LOOP" in out),
              f"rc={rc} | {vline(out)}")

        # 4. KRYH-Chronos 3-Timescale: Legit Gradual Skill Growth -> ALLOW TIER-1 (0% FP!)
        rc, out = run_cli(base_a + ["--account", "ChronosMainV10", "--sim-v10", "chronos_legit_skill_growth_fp"])
        check("4_ZeroFP_Chronos_LegitSkillGrowth_Allow",
              (rc == 0 and "VERDICT ALLOW TIER-1" in out and "CHRONOS_RAGE_TOGGLE" not in out),
              f"rc={rc} | {vline(out)}")

        # 5. KRYH-Chronos 3-Timescale: Round-11 Rage-Toggle / Sudden Seat Swap on Same PC!
        rc, out = run_cli(base_a + ["--account", "ChronosMainV10", "--sim-v10", "chronos_round11_rage_toggle"])
        check("5_Chronos_Round11RageToggle_Catch",
              (rc == 0 and "CHRONOS_RAGE_TOGGLE_OR_SEAT_SWAP" in out and "adaptiveHoney=1" in out),
              f"rc={rc} | {vline(out)}")

        # 6. Active Micro-Reflex Challenge: Replayed / Forged reflexSeed -> DETERMINISTIC BAN!
        rc, out = run_cli(base_a + ["--account", "ReflexReplayCheater", "--sim-v10", "reflex_replay_bad_seed"])
        check("6_ActiveReflex_ReplayForgedSeed_Ban",
              (rc == 2 and "ACTIVE_REFLEX_REPLAY_OR_SEED_FORGERY" in out),
              f"rc={rc} | {vline(out)}")

        # 7. Blinded Federated Cross-Studio Threat Bridge:
        #    7a) Confirm cheater banned in Studio Alpha emits blinded KRYF-... token!
        run_cli(["--purge-tracers"])
        rc_ban, _ = run_cli(base_a + ["--account", "StudioAlphaCheater", "--sim-forge-proof"])
        fed_lines = fed_oracle.read_text(encoding="utf-8").splitlines() if fed_oracle.exists() else []
        check("7a_StudioAlpha_EmitsBlindedFedBanToken",
              (rc_ban == 2 and len(fed_lines) >= 1 and "KRYF-" in fed_lines[-1]),
              f"banRc={rc_ban}, oracleEntries={len(fed_lines)}")

        #    7b) Clean unrelated player enters Studio Beta -> ALLOW TIER-1 (Zero-FP!)
        run_cli(["--purge-tracers"])
        rc_cb, out_cb = run_cli(base_b + ["--account", "InnocentStudioBetaPlayer", "--sim-v8", "brother_same_pc_fp"])
        check("7b_StudioBeta_CleanPlayer_ZeroFP",
              (rc_cb == 0 and "VERDICT ALLOW TIER-1" in out_cb and "FEDERATED_PRIOR" not in out_cb),
              f"rc={rc_cb} | {vline(out_cb)}")

        #    7c) Banned human from Studio Alpha enters Studio Beta on a BRAND-NEW PC (0 local bans, 0/14 tracers, different Q_tenant!)
        #        -> MUST trigger FEDERATED_PRIOR_SHADOW_WATCH (NO blind auto-ban!)
        run_cli(["--purge-tracers"])
        rc_fb, out_fb = run_cli(base_b + ["--account", "BrandNewAccInStudioBeta", "--sim-v10", "federated_cross_studio_cheater"])
        check("7c_StudioBeta_CrossStudioFedShadowWatch",
              (rc_fb == 0 and "FEDERATED_PRIOR_SHADOW_WATCH(KRYF-" in out_fb and "adaptiveHoney=1" in out_fb),
              f"rc={rc_fb} | {vline(out_fb)}")

    finally:
        for pt in (PORT_ALPHA, PORT_BETA):
            try:
                run_cli(["--shutdown-server", "--host", "127.0.0.1", "--port", str(pt), "--admin-token", ADMIN_TOK], timeout=5)
            except Exception:
                pass
        for p in (srv_a, srv_b, sc_proc):
            try:
                p.terminate()
                p.wait(timeout=3)
            except Exception:
                p.kill()
        for f in (sc_log, sa_log, sb_log):
            f.close()

        run_cli(["--purge-tracers"])
        rc_scan, out_scan = run_cli(["--scan-tracers"])
        check("8_HostHygiene_ZeroTracers", (rc_scan == 0 and "Found=0/14" in out_scan and "RecoveredToken=<none>" in out_scan), out_scan.strip())
        for tag, logp in (("ALPHA", TMP_DIR / "studio_alpha.log"), ("BETA", TMP_DIR / "studio_beta.log")):
            try:
                for ln in logp.read_text(encoding="utf-8", errors="replace").splitlines():
                    if any(k in ln for k in ("ENTANGLED-10.0", "CHRONOS-10.0", "FEDERATED-ORACLE-10.0")):
                        print(f"  [{tag}] {ln}", flush=True)
            except Exception:
                pass
        shutil.rmtree(TMP_DIR, ignore_errors=True)

    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print(f"\n=== KRY ANTI-SPOOFING 10.0 ENTANGLED PHYSICS SUMMARY: {passed}/{total} PASSED ===", flush=True)
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
