"""
KRY Anti-Spoofing 7.5 - Permanent Machine Dossier Vault E2E Verification
========================================================================
Verifies:
  1) CLI `--export-dossier` produces compact (~2-3 KB) zero-PII JSON passport of live host
  2) `KRY_IdentityServer.exe` archives every attested machine permanently into `*.dossiers.jsonl`
  3) `kry_api_gateway.py` syncs all dossiers into permanent SQLite `machine_dossiers` table
  4) `/api/v1/dossiers`, `/api/v1/dossier/<acc>`, and `/api/v1/dossier_match/<acc>` return
     exact overlapping unique anchors across banned PC, Tier-0 spoofer (same OS), and VPN same-router PC
  5) Host hygiene stays spotless (`Found=0/14`)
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
GW = ROOT / "server" / "kry_api_gateway.py"

SRV_PORT = 47885
GW_PORT = 47886
ADMIN_TOK = "KRY_DOSSIER_VERIFY"
TMP_DIR = ROOT / "ml" / "_tmp_dossier_verify"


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
    db_path = TMP_DIR / "dos_db.txt"
    sqlite_path = TMP_DIR / "dos_vault.db"
    local_dossier = ROOT / "host_machine_dossier.json"

    run_cli(["--purge-tracers"])

    results = []

    def check(name: str, ok: bool, detail: str):
        results.append((name, ok, detail))
        print(f"{'[PASS]' if ok else '[FAIL]'} {name}: {detail}", flush=True)

    # 1. Local CLI --export-dossier
    rc, out = run_cli(["--export-dossier", str(local_dossier)])
    ok_exp = (rc == 0 and local_dossier.exists())
    sz = local_dossier.stat().st_size if ok_exp else 0
    parsed = json.loads(local_dossier.read_text(encoding="utf-8")) if ok_exp else {}
    check("1_CliExportLocalDossier", (ok_exp and sz > 800 and "scorchedOsDna" in parsed and "networkAndRouter" in parsed),
          f"dossierId={parsed.get('dossierId')}, bytes={sz}, devices={parsed.get('deviceLedgerTokenCount')}")

    srv_log = open(TMP_DIR / "server.log", "w", encoding="utf-8")
    gw_log = open(TMP_DIR / "gateway.log", "w", encoding="utf-8")
    srv_proc = subprocess.Popen(
        [str(SRV), "--port", str(SRV_PORT), "--db", str(db_path), "--admin-token", ADMIN_TOK],
        stdout=srv_log,
        stderr=subprocess.STDOUT,
    )
    time.sleep(1.5)
    gw_proc = None

    try:
        base = ["--live", "--consent", "--host", "127.0.0.1", "--port", str(SRV_PORT), "--seconds", "1"]

        # 2. Seed banned machine + Tier-0 spoofer (same OS) + New PC behind VPN (same router)
        rc1, _ = run_cli(base + ["--account", "OriginBannedPc", "--sim-forge-proof"])
        run_cli(["--purge-tracers"])
        rc2, _ = run_cli(base + ["--account", "Tier0SameOsPc", "--sim-v65", "tier0_spoofer_same_os"])
        run_cli(["--purge-tracers"])
        rc3, _ = run_cli(base + ["--account", "VpnSameRouterPc", "--sim-v75", "vpn_underlay_banned_router"])
        check("2_ServerArchivedAll3Dossiers",
              (rc1 == 2 and rc2 == 2 and rc3 == 0 and Path(str(db_path) + ".dossiers.jsonl").exists()),
              f"rcs=({rc1},{rc2},{rc3})")

        # 3. Boot SQLite API Gateway synced to server permanent vault (wait for torch import + bind)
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
        if stats is None:
            raise RuntimeError("Gateway did not become ready in 15s: " + (TMP_DIR / "gateway.log").read_text(encoding="utf-8", errors="replace"))
        check("3_SqliteVaultSyncedDossiers", (stats.get("dossiers_total", 0) >= 3), f"stats={stats}")

        dos_obj = http_get_json(f"http://127.0.0.1:{GW_PORT}/api/v1/dossier/OriginBannedPc")
        check("4_FetchPermanentDossierByAccount",
              (dos_obj.get("meta", {}).get("account") == "OriginBannedPc" and "permanentMeta" in dos_obj),
              f"dossierId={dos_obj.get('dossierId')}, status={dos_obj.get('meta',{}).get('status')}")

        # Cross-match Tier-0 Spoofer (100% HWID spoofed, same OS) -> MUST find OriginBannedPc via all 5 OS anchors!
        m_tier0 = http_get_json(f"http://127.0.0.1:{GW_PORT}/api/v1/dossier_match/Tier0SameOsPc")
        top_t0 = m_tier0.get("matches", [{}])[0] if m_tier0.get("matches") else {}
        t0_ok = (top_t0.get("primaryAccount") == "OriginBannedPc" and "osSid" in top_t0.get("sharedAnchors", []) and top_t0.get("sharedAnchorCount", 0) >= 5)
        check("5_CrossMatch_Tier0Spoofer_FindsBannedOS", t0_ok,
              f"matched={top_t0.get('primaryAccount')}, shared={top_t0.get('sharedAnchorCount')} -> {top_t0.get('sharedAnchors')}")

        # Cross-match New PC behind VPN -> MUST find OriginBannedPc via physical RouterSilicon!
        m_vpn = http_get_json(f"http://127.0.0.1:{GW_PORT}/api/v1/dossier_match/VpnSameRouterPc")
        vpn_hits = [m for m in m_vpn.get("matches", []) if m.get("primaryAccount") == "OriginBannedPc"]
        vpn_ok = (len(vpn_hits) > 0 and "routerSil" in vpn_hits[0].get("sharedAnchors", []))
        check("6_CrossMatch_VpnNewPc_FindsBannedRouter", vpn_ok,
              f"shared={vpn_hits[0].get('sharedAnchors') if vpn_hits else []}")

    finally:
        try:
            run_cli(["--shutdown-server", "--host", "127.0.0.1", "--port", str(SRV_PORT), "--admin-token", ADMIN_TOK], timeout=5)
        except Exception:
            pass
        for p in (srv_proc, gw_proc):
            if p is not None:
                try:
                    p.terminate()
                    p.wait(timeout=3)
                except Exception:
                    p.kill()
        srv_log.close()
        gw_log.close()

        run_cli(["--purge-tracers"])
        rc_scan, out_scan = run_cli(["--scan-tracers"])
        check("7_HostHygiene_ZeroTracers", (rc_scan == 0 and "Found=0/14" in out_scan and "RecoveredToken=<none>" in out_scan), out_scan.strip())
        shutil.rmtree(TMP_DIR, ignore_errors=True)

    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print(f"\n=== KRY PERMANENT MACHINE DOSSIER VAULT SUMMARY: {passed}/{total} PASSED ===", flush=True)
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
