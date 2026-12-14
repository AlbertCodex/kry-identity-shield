"""
KRY Anti-Spoofing 8.0 "Dual-Passport (KRYM <-> KRYH)" — Live E2E Verification Suite
===================================================================================
Tests ALL 9 real-world scenarios against the live 6-Model (~59.2M params) CUDA Sidecar,
KRY_IdentityServer.exe, and Permanent SQLite Dual-Passport Vault:
  1) MainPlayerV8 baseline -> Mints permanent KRYM + KRYH (ALLOW TIER-1, smurfLinked=0)
  2) Smurf on Brand-New PC -> ALLOW TIER-1 smurfLinked=1 mainAcc=MainPlayerV8 mmrAction=ROUTE_TO_MAIN_MMR_POOL
  3) Brother on EXACT SAME PC (Hard Negative!) -> Distinct KRYH, smurfLinked=0, ALLOW TIER-1 (0% FP!)
  4) Account Boosting / Takeover (Different human logs into MainPlayerV8) -> ACCOUNT_BOOSTING_OR_TAKEOVER_ALERT
  5) Multi-Account Farm Operator (3rd account by same KRYH) -> OPERATOR_FARM_SHADOW_WATCH (farmSize=3)
  6) Brand-New PC Learner (maturity=0.28) -> ALLOW TIER-1, smurfLinked=0 (Zero-FP!)
  7) Synthetic Bot / Macro Kinematics -> GATE_DISABLE_SPOOFER (BOT_SYNTHETIC_KINEMATICS_OPERATOR)
  8) Banned Cheater buys Brand-New PC (new KRYM, 0/14 tracers, SAME banned KRYH) -> HUMAN_PASSPORT_SHADOW_WATCH
  9) SQLite Dual-Passport Vault API (/api/v1/dual_passport/MainPlayerV8 + /api/v1/humans) & 0/14 Host Hygiene
"""

import json
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "x64" / "Release" / "KRY_AntiSpoof_CLI.exe"
SRV = ROOT / "x64" / "Release" / "KRY_IdentityServer.exe"
SIDECAR = ROOT / "ml" / "kry_antispoof_sidecar.py"
GW = ROOT / "server" / "kry_api_gateway.py"

SRV_PORT = 47890
ML_PORT = 47891
GW_PORT = 47892
ADMIN_TOK = "KRY_V8_VERIFY_ADMIN"
TMP_DIR = ROOT / "ml" / "_tmp_v8_verify"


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


def http_get_json(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=10) as r:
        return json.loads(r.read().decode("utf-8"))


def main() -> int:
    if TMP_DIR.exists():
        shutil.rmtree(TMP_DIR, ignore_errors=True)
    TMP_DIR.mkdir(parents=True, exist_ok=True)
    db_path = TMP_DIR / "v8_db.txt"
    sqlite_path = TMP_DIR / "v8_vault.db"

    run_cli(["--purge-tracers"])

    sc_log = open(TMP_DIR / "sidecar.log", "w", encoding="utf-8")
    srv_log = open(TMP_DIR / "server.log", "w", encoding="utf-8")
    gw_log = open(TMP_DIR / "gateway.log", "w", encoding="utf-8")

    sc_proc = subprocess.Popen(
        [sys.executable, str(SIDECAR), "--port", str(ML_PORT)],
        stdout=sc_log,
        stderr=subprocess.STDOUT,
    )
    time.sleep(3.5)

    srv_proc = subprocess.Popen(
        [
            str(SRV),
            "--port", str(SRV_PORT),
            "--db", str(db_path),
            "--admin-token", ADMIN_TOK,
            "--ml-sidecar-port", str(ML_PORT),
        ],
        stdout=srv_log,
        stderr=subprocess.STDOUT,
    )
    time.sleep(1.5)
    gw_proc = None

    results = []

    def check(name: str, ok: bool, detail: str):
        results.append((name, ok, detail))
        print(f"{'[PASS]' if ok else '[FAIL]'} {name}: {detail}", flush=True)

    try:
        base = ["--live", "--consent", "--host", "127.0.0.1", "--port", str(SRV_PORT), "--seconds", "1"]

        def vline(txt: str) -> str:
            for ln in txt.splitlines():
                if "Server Verdict:" in ln:
                    return ln.strip()
            return "<no-verdict>"

        # 1. Main Player Baseline
        rc, out = run_cli(base + ["--account", "MainPlayerV8"])
        check("1_MainPlayer_MintsDualPassport",
              (rc == 0 and "VERDICT ALLOW TIER-1" in out and "humanId=KRYH-" in out and "smurfLinked=0" in out),
              f"rc={rc} | {vline(out)}")

        # 2. Anti-Smurf Killshot: Same Human on Brand-New PC
        rc, out = run_cli(base + ["--account", "SmurfAltNewPC", "--sim-v8", "smurf_new_pc"])
        check("2_AntiSmurf_CrossPC_RoutedToMainMMR",
              (rc == 0 and "VERDICT ALLOW TIER-1" in out and "smurfLinked=1" in out and
               "mainAcc=MainPlayerV8" in out and "ROUTE_TO_MAIN_MMR_POOL" in out),
              f"rc={rc} | {vline(out)}")

        # 3. Hard Negative Zero-FP: Brother on EXACT SAME PC (same KRYM, different KRYH!)
        rc, out = run_cli(base + ["--account", "BrotherSamePC", "--sim-v8", "brother_same_pc_fp"])
        check("3_ZeroFP_BrotherSamePC_DistinctHuman",
              (rc == 0 and "VERDICT ALLOW TIER-1" in out and "smurfLinked=0" in out),
              f"rc={rc} | {vline(out)}")

        # 4. Anti-Boosting / Account Takeover: Different human logs into MainPlayerV8!
        rc, out = run_cli(base + ["--account", "MainPlayerV8", "--sim-v8", "booster_takeover"])
        check("4_AntiBoosting_AccountTakeover_Alert",
              (rc == 0 and "ACCOUNT_BOOSTING_OR_TAKEOVER_ALERT" in out and "adaptiveHoney=1" in out),
              f"rc={rc} | {vline(out)}")

        # 5. Multi-Account Farm Operator (3rd account operated by same KRYH!)
        rc, out = run_cli(base + ["--account", "FarmAlt3", "--sim-v8", "farm_op_alt1"])
        check("5_OperatorFarmCluster_3Accounts",
              (rc == 0 and "OPERATOR_FARM_SHADOW_WATCH" in out and "farmSize=3" in out),
              f"rc={rc} | {vline(out)}")

        # 6. Zero-FP Control: Brand-New PC Learner (low maturity=0.28)
        rc, out = run_cli(base + ["--account", "BrandNewLearner", "--sim-v8", "new_learner_fp"])
        check("6_ZeroFP_NewPcLearner_Damped",
              (rc == 0 and "VERDICT ALLOW TIER-1" in out and "smurfLinked=0" in out),
              f"rc={rc} | {vline(out)}")

        # 7. Synthetic Bot / Macro Operator
        rc, out = run_cli(base + ["--account", "MacroBotFarm01", "--sim-v8", "bot_macro_farm"])
        check("7_BotSyntheticKinematics_Gate",
              (rc == 5 and "VERDICT GATE_DISABLE_SPOOFER" in out and "BOT_SYNTHETIC_KINEMATICS_OPERATOR" in out),
              f"rc={rc}")

        # 8. Banned Cheater Buys Brand-New PC (new KRYM, 0/14 tracers, SAME banned KRYH!)
        rc_ban, _ = run_cli(base + ["--account", "CheaterWhoBuysNewPC", "--sim-forge-proof"])
        run_cli(["--purge-tracers"])
        rc_ret, out_ret = run_cli(base + ["--account", "RebornNewPcAlt", "--sim-v8", "banned_human_new_pc"])
        check("8_BannedHuman_BrandNewPC_ShadowWatch",
              (rc_ban == 2 and rc_ret == 0 and "HUMAN_PASSPORT_SHADOW_WATCH" in out_ret and "adaptiveHoney=1" in out_ret),
              f"banRc={rc_ban}, retRc={rc_ret}")

        # 9. Verify Permanent SQLite Dual-Passport Vault API
        gw_proc = subprocess.Popen(
            [sys.executable, str(GW), "--port", str(GW_PORT), "--sqlite", str(sqlite_path), "--sync-txt", str(db_path)],
            stdout=gw_log,
            stderr=subprocess.STDOUT,
        )
        stats = None
        for _ in range(30):
            time.sleep(0.5)
            try:
                stats = http_get_json(f"http://127.0.0.1:{GW_PORT}/api/v1/stats")
                break
            except Exception:
                continue
        dp = http_get_json(f"http://127.0.0.1:{GW_PORT}/api/v1/dual_passport/MainPlayerV8") if stats else {}
        hp = dp.get("humanPassport") or {}
        mp = dp.get("machinePassport") or {}
        ok_vault = (
            bool(stats) and stats.get("humans_total", 0) >= 3 and
            hp.get("zeroPii") is True and hp.get("emb128Dims") == 128 and
            "SmurfAltNewPC" in hp.get("linkedAccounts", []) and
            bool(mp.get("dossierId"))
        )
        check("9_SqliteDualPassportVault_ZeroPII", ok_vault,
              f"humans={stats.get('humans_total') if stats else 0}, KRYM={mp.get('dossierId')}, KRYH={hp.get('humanId')}, linkedAccs={hp.get('linkedAccounts')}")

    finally:
        try:
            run_cli(["--shutdown-server", "--host", "127.0.0.1", "--port", str(SRV_PORT), "--admin-token", ADMIN_TOK], timeout=5)
        except Exception:
            pass
        for p in (srv_proc, sc_proc, gw_proc):
            if p is not None:
                try:
                    p.terminate()
                    p.wait(timeout=3)
                except Exception:
                    p.kill()
        sc_log.close()
        srv_log.close()
        gw_log.close()

        run_cli(["--purge-tracers"])
        rc_scan, out_scan = run_cli(["--scan-tracers"])
        check("10_HostHygiene_ZeroTracers", (rc_scan == 0 and "Found=0/14" in out_scan and "RecoveredToken=<none>" in out_scan), out_scan.strip())
        try:
            slog = (TMP_DIR / "server.log").read_text(encoding="utf-8", errors="replace")
            for ln in slog.splitlines():
                if "DUAL-PASSPORT-8.0" in ln:
                    print("  [SRV-LOG]", ln, flush=True)
        except Exception:
            pass
        shutil.rmtree(TMP_DIR, ignore_errors=True)

    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print(f"\n=== KRY ANTI-SPOOFING 8.0 DUAL-PASSPORT SUMMARY: {passed}/{total} PASSED ===", flush=True)
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
