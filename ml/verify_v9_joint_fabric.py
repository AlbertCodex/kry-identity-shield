"""
KRY Anti-Spoofing 9.0 "Joint Identity Fabric" - Live End-to-End Verification Suite
==================================================================================
Tests ALL 10 v9.0 breakthroughs against the live 6-Model (~59.27M params) CUDA Sidecar
(with KryHumanPassportNetV9 probabilistic mu+kappa!), KRY_IdentityServer.exe, and SQLite Vault:
  1) Live Host Modular KRY_AntiSpoof.dll + WM_INPUT + HID-Crystal Sync -> Zero-FP
  2) Baseline Player -> ALLOW TIER-1, high vMF kappa (~23), Cancelable BioHash Q_tenant active
  3) Pro-Player Combat Acceleration -> ALLOW TIER-1 (0% FP on Self-Kinematic Bifurcation!)
  4) Mid-Match Aimbot Toggle / Live Handover -> MID_MATCH_SELF_BIFURCATION + adaptiveHoney=1
  5) HID-to-Silicon Dual-Injection (KMBox / 2nd-PC Mouse) -> GATE_DISABLE_SPOOFER
  6) KRYM Hardware Evolution: Legit GPU Upgrade -> ALLOW TIER-1 hwEvo=LEGIT_HARDWARE_UPGRADE (0% FP!)
  7) KRYM Hardware Evolution: Impossible 4-Domain Teleport -> GATE_DISABLE_SPOOFER (IMPOSSIBLE_HARDWARE_TELEPORT)
  8) Cancelable Orthogonal BioHash Cross-Tenant Unlinkability Proof:
     |cos(Q_GameA * z, Q_GameB * z)| < 0.25 while intra-tenant cosine preserved!
  9) 5-Node Heterogeneous Graph REST API (/api/v1/hetero_graph)
 10) Host Hygiene Check -> Found=0/14
"""

import json
import math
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

SRV_PORT_A = 47895
SRV_PORT_B = 47896
ML_PORT = 47897
GW_PORT = 47898
ADMIN_TOK = "KRY_V9_VERIFY_ADMIN"
TMP_DIR = ROOT / "ml" / "_tmp_v9_verify"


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


def cosine(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    return dot / (na * nb + 1e-12)


def main() -> int:
    if TMP_DIR.exists():
        shutil.rmtree(TMP_DIR, ignore_errors=True)
    TMP_DIR.mkdir(parents=True, exist_ok=True)
    db_a = TMP_DIR / "v9_tenant_a.txt"
    db_b = TMP_DIR / "v9_tenant_b.txt"
    sqlite_path = TMP_DIR / "v9_vault.db"

    run_cli(["--purge-tracers"])

    results = []

    def check(name: str, ok: bool, detail: str):
        results.append((name, ok, detail))
        print(f"{'[PASS]' if ok else '[FAIL]'} {name}: {detail}", flush=True)

    # 1. Modular Python SDK + Live Host Audit
    sys.path.insert(0, str(ROOT / "bindings" / "python"))
    from kry_antispoof import KryAntiSpoofClient
    sdk = KryAntiSpoofClient()
    audit = sdk.collect_audit()
    check("1_LiveHost_ModularSDK_RawInput_ZeroFP",
          (audit["trustScore"] >= 80 and audit["hidDualInject"] == 0 and audit["isGuestVm"] == 0 and bool(audit["hidSync"])),
          f"trust={audit['trustScore']}, hidDual={audit['hidDualInject']}, tremor={audit['tremor8To12Hz']}, hidSync={audit['hidSync']}")

    sc_log = open(TMP_DIR / "sidecar.log", "w", encoding="utf-8")
    srv_a_log = open(TMP_DIR / "srv_a.log", "w", encoding="utf-8")
    srv_b_log = open(TMP_DIR / "srv_b.log", "w", encoding="utf-8")
    gw_log = open(TMP_DIR / "gw.log", "w", encoding="utf-8")

    sc_proc = subprocess.Popen([sys.executable, str(SIDECAR), "--port", str(ML_PORT)], stdout=sc_log, stderr=subprocess.STDOUT)
    time.sleep(3.5)

    srv_a = subprocess.Popen(
        [str(SRV), "--port", str(SRV_PORT_A), "--db", str(db_a), "--admin-token", ADMIN_TOK,
         "--ml-sidecar-port", str(ML_PORT), "--tenant-salt", "GAME_STUDIO_ALPHA_SECRET_Q"],
        stdout=srv_a_log, stderr=subprocess.STDOUT,
    )
    srv_b = subprocess.Popen(
        [str(SRV), "--port", str(SRV_PORT_B), "--db", str(db_b), "--admin-token", ADMIN_TOK,
         "--ml-sidecar-port", str(ML_PORT), "--tenant-salt", "GAME_STUDIO_BETA_DIFFERENT_Q"],
        stdout=srv_b_log, stderr=subprocess.STDOUT,
    )
    time.sleep(1.5)
    gw_proc = None

    try:
        base_a = ["--live", "--consent", "--host", "127.0.0.1", "--port", str(SRV_PORT_A), "--seconds", "1"]
        base_b = ["--live", "--consent", "--host", "127.0.0.1", "--port", str(SRV_PORT_B), "--seconds", "1"]

        # 2. Baseline Player on Tenant A (mints BioHashed KRYH with high vMF kappa!)
        rc, out = run_cli(base_a + ["--account", "FabricMainV9"])
        check("2_Baseline_ProbabilisticKappa_BioHash",
              (rc == 0 and "VERDICT ALLOW TIER-1" in out and "kappa=" in out and "humanId=KRYH-" in out),
              f"rc={rc}")

        # 3. Pro-Player Combat Zero-FP (higher velocity/accel in combat, SAME biomechanics!)
        rc, out = run_cli(base_a + ["--account", "ProPlayerCombat", "--sim-v9", "pro_combat_zero_fp"])
        check("3_ZeroFP_ProCombat_NoFalseBifurcation",
              (rc == 0 and "VERDICT ALLOW TIER-1" in out and "MID_MATCH_SELF_BIFURCATION" not in out),
              f"rc={rc}")

        # 4. Mid-Match Self-Kinematic Bifurcation (Aimbot Toggle / Live Handover!)
        rc, out = run_cli(base_a + ["--account", "AimbotToggleMidMatch", "--sim-v9", "self_bifurcation_aimbot"])
        check("4_SelfKinematicBifurcation_MidMatchCatch",
              (rc == 0 and "MID_MATCH_SELF_BIFURCATION" in out and "adaptiveHoney=1" in out),
              f"rc={rc}")

        # 5. HID-to-Silicon Dual-Injection (KMBox / 2nd-PC Mouse)
        rc, out = run_cli(base_a + ["--account", "KmBoxDualMouse", "--sim-v9", "hid_kmbox_dual_inject"])
        check("5_HidToSilicon_DualInjection_Gate",
              (rc == 5 and "VERDICT GATE_DISABLE_SPOOFER" in out and "HID_CRYSTAL_DUAL_INJECTION" in out),
              f"rc={rc}")

        # 6. KRYM Hardware Evolution: Legit Single-Component GPU Upgrade (0% FP!)
        rc, out = run_cli(base_a + ["--account", "FabricMainV9", "--sim-v9", "hw_legit_gpu_upgrade"])
        check("6_ZeroFP_HardwareEvolution_LegitGpuUpgrade",
              (rc == 0 and "VERDICT ALLOW TIER-1" in out and "hwEvo=LEGIT_HARDWARE_UPGRADE" in out),
              f"rc={rc}")

        # 7. KRYM Hardware Evolution: Impossible 4-Domain Hardware Teleport (Spoofer!)
        rc, out = run_cli(base_a + ["--account", "FabricMainV9", "--sim-v9", "hw_impossible_teleport"])
        check("7_HardwareEvolution_ImpossibleTeleport_Catch",
              (rc == 5 and "VERDICT GATE_DISABLE_SPOOFER" in out and "IMPOSSIBLE_HARDWARE_TELEPORT" in out),
              f"rc={rc}")

        # 8. Cancelable Orthogonal BioHash Cross-Tenant Unlinkability Proof
        rc_b, _ = run_cli(base_b + ["--account", "FabricMainV9"])
        h_a = json.loads(Path(str(db_a) + ".humans.jsonl").read_text(encoding="utf-8").splitlines()[0])
        h_b = json.loads(Path(str(db_b) + ".humans.jsonl").read_text(encoding="utf-8").splitlines()[0])
        cross_cos = abs(cosine(h_a["emb128"], h_b["emb128"]))
        check("8_CancelableBioHash_CrossTenantUnlinkable",
              (rc_b == 0 and h_a.get("bioHashOrthogonal") is True and cross_cos < 0.25 and h_a["humanId"] != h_b["humanId"]),
              f"|cos(Q_Alpha*z, Q_Beta*z)|={cross_cos:.4f} (unlinkable!), kappa={h_a.get('kappa')}")

        # 9. 5-Node Heterogeneous Graph REST API
        gw_proc = subprocess.Popen(
            [sys.executable, str(GW), "--port", str(GW_PORT), "--sqlite", str(sqlite_path), "--sync-txt", str(db_a)],
            stdout=gw_log, stderr=subprocess.STDOUT,
        )
        hg = None
        for _ in range(30):
            time.sleep(0.5)
            try:
                hg = http_get_json(f"http://127.0.0.1:{GW_PORT}/api/v1/hetero_graph")
                break
            except Exception:
                continue
        ok_hg = (bool(hg) and len(hg.get("nodeTypes", [])) == 5 and len(hg.get("edges", [])) >= 3)
        check("9_Hetero5NodeGraph_API", ok_hg,
              f"nodeTypes={hg.get('nodeTypes') if hg else []}, edges={len(hg.get('edges', [])) if hg else 0}")

    finally:
        for pt in (SRV_PORT_A, SRV_PORT_B):
            try:
                run_cli(["--shutdown-server", "--host", "127.0.0.1", "--port", str(pt), "--admin-token", ADMIN_TOK], timeout=5)
            except Exception:
                pass
        for p in (srv_a, srv_b, sc_proc, gw_proc):
            if p is not None:
                try:
                    p.terminate()
                    p.wait(timeout=3)
                except Exception:
                    p.kill()
        for f in (sc_log, srv_a_log, srv_b_log, gw_log):
            f.close()

        run_cli(["--purge-tracers"])
        rc_scan, out_scan = run_cli(["--scan-tracers"])
        check("10_HostHygiene_ZeroTracers", (rc_scan == 0 and "Found=0/14" in out_scan and "RecoveredToken=<none>" in out_scan), out_scan.strip())
        try:
            for ln in (TMP_DIR / "srv_a.log").read_text(encoding="utf-8", errors="replace").splitlines():
                if "JOINT-FABRIC-9.0" in ln or "HETERO-5NODE" in ln:
                    print("  [SRV-LOG]", ln, flush=True)
        except Exception:
            pass
        shutil.rmtree(TMP_DIR, ignore_errors=True)

    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print(f"\n=== KRY ANTI-SPOOFING 9.0 JOINT IDENTITY FABRIC SUMMARY: {passed}/{total} PASSED ===", flush=True)
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
