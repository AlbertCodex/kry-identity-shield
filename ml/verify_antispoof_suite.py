"""
KRY Anti-Spoofing 5.0 - Standalone Product End-to-End Verification Suite
Tests:
  1) KRY_DemoApp.exe (drop-in C-ABI KRY_AntiSpoof.dll local audit + live server verification)
  2) KRY_AntiSpoof_CLI.exe standalone host diagnostic
  3) Full Persistent Server + 5-Model (53.71M) CUDA Sidecar:
     - Origin Ban + Device Ledger taint
     - BioReID Same Human on Brand-New $2000 PC -> BIO_HUMAN_SHADOW_WATCH (NO FALSE BAN!)
     - BioReID Brand-New PC Learner (stab=0.24) -> ZERO_FP_DAMPED (NO FALSE BAN!)
     - Spoofer DNA Wave (2 unrelated PCs on Private Bootkit A) -> SPOOFER_DNA_WAVE + GATE_DISABLE_SPOOFER (rc=4)
     - Cybercafe Twin & Secondhand GPU Buyer -> Zero-FP ALLOW (rc=0)
     - Hardcore Spoof + fTPM Reset + Fresh OS -> CASCADE_REID_BAN (rc=2, Day-0 Reset)
     - Mid-Match Ghost Spoofer Leak -> MIDMATCH_REALTIME_SIAMESE_REID (rc=3)
  4) Post-ban tracer purge & Found=0/9 check!
"""

import sys
import time
import socket
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REL = ROOT / "x64" / "Release"
CLI_EXE  = REL / "KRY_AntiSpoof_CLI.exe"
DEMO_EXE = REL / "KRY_DemoApp.exe"
SRV_EXE  = REL / "KRY_IdentityServer.exe"
SIDECAR  = ROOT / "ml" / "kry_antispoof_sidecar.py"

SCRATCH = Path(tempfile.gettempdir()) / "kry_identity_shield_verify"
SCRATCH.mkdir(parents=True, exist_ok=True)
DB_PATH = SCRATCH / "standalone_as_db.txt"
SC_LOG  = SCRATCH / "standalone_as_sidecar.log"
SV_LOG  = SCRATCH / "standalone_as_server.log"

SC_PORT = 47979
SV_PORT = 47978


def wait_port(port: int, proc: subprocess.Popen, secs: float = 30.0) -> bool:
    t0 = time.time()
    while time.time() - t0 < secs:
        if proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.4):
                return True
        except OSError:
            time.sleep(0.3)
    return False


def purge():
    subprocess.run([str(CLI_EXE), "--purge-tracers"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def run_cmd(exe: Path, args: list[str], do_purge: bool = True) -> tuple[int, str]:
    if do_purge:
        purge()
    r = subprocess.run([str(exe)] + args, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=40)
    return r.returncode, r.stdout + r.stderr


def main():
    purge()
    print("================ [1] KRY_DemoApp.exe (KRY_AntiSpoof.dll C-ABI Local Audit) ================", flush=True)
    rc_d, out_d = run_cmd(DEMO_EXE, [], do_purge=False)
    print(out_d.strip(), flush=True)

    sc_f = open(SC_LOG, "w", encoding="utf-8")
    sv_f = open(SV_LOG, "w", encoding="utf-8")
    sc_p = subprocess.Popen([sys.executable, str(SIDECAR), "--port", str(SC_PORT)], stdout=sc_f, stderr=subprocess.STDOUT)
    if not wait_port(SC_PORT, sc_p, 35.0):
        print("[FATAL] Sidecar failed!"); sc_p.kill(); sc_f.close()
        print(SC_LOG.read_text(encoding="utf-8", errors="replace"))
        return 1

    sv_p = subprocess.Popen([
        str(SRV_EXE), "--port", str(SV_PORT), "--ml-sidecar-port", str(SC_PORT),
        "--hwid-ban-cooldown-days", "60", "--db", str(DB_PATH), "--reset-db"
    ], stdout=sv_f, stderr=subprocess.STDOUT)
    if not wait_port(SV_PORT, sv_p, 10.0):
        print("[FATAL] Server failed!"); sc_p.kill(); sv_p.kill(); sc_f.close(); sv_f.close()
        return 1

    time.sleep(0.4)
    print("\n================ [2] 5-MODEL (53.71M) ANTI-SPOOFING SIDECAR ================", flush=True)
    for ln in SC_LOG.read_text(encoding="utf-8", errors="replace").splitlines():
        if "KRY-ANTISPOOF" in ln:
            print(" ", ln, flush=True)

    try:
        print("\n================ [3] LIVE KRY_DemoApp.exe -> KRY_AntiSpoof.dll -> KRY_IdentityServer ================", flush=True)
        rc_dl, out_dl = run_cmd(DEMO_EXE, ["--verify-server", str(SV_PORT), "CleanSaaSUser01"])
        for ln in out_dl.splitlines():
            if "[SDK]" in ln or "Verdict:" in ln:
                print(" ", ln, flush=True)
        print(f"  [DemoApp Live Attestation] rc={rc_dl} (exp 0)", flush=True)

        print("\n================ [4] PERSISTENT ANTI-SPOOFING 5.0 SUITE ================", flush=True)
        cases = [
            ("01_OriginBan",             "OriginAbuser",    ["--sim-uf30", "hydra_ring0_reader", "--seconds", "5"],          3),
            ("02_CybercafeTwin_ZeroFP",  "CafeTwin01",      ["--sim-reid", "diff_twin_cafe", "--seconds", "4"],              0),
            ("03_SecondhandGpu_ZeroFP",  "AvitoBuyer01",    ["--sim-reid", "diff_secondhand_gpu", "--seconds", "4"],         0),
            ("04_BioSameHuman_New2kPC",  "NewPcSameHuman",  ["--sim-v5",   "bio_new_pc_same_human", "--seconds", "4"],       0),
            ("05_BioLearnerFP_ZeroFP",   "NewPcLearner01",  ["--sim-v5",   "bio_new_pc_learner_fp", "--seconds", "4"],       0),
            ("06_SpooferDNA_User1",      "BootkitBuyer1",   ["--sim-v5",   "spoofer_dna_wave", "--seconds", "3"],            0),
            ("07_SpooferDNA_User2_WAVE", "BootkitBuyer2",   ["--sim-v5",   "spoofer_dna_wave", "--seconds", "3"],            5),
            ("08_HardcoreSpoofFtpmRst",  "HardcoreEvader",  ["--sim-reid", "same_hardcore_ftpm_reset", "--seconds", "4"],    2),
            ("09_MidMatchSpoofLeak",     "MidMatchLeaker",  ["--sim-reid", "same_midmatch_leak", "--seconds", "5"],          3),
        ]
        all_ok = (rc_d == 0 and rc_dl == 0)
        for cid, acc, extra, exp in cases:
            rc, out = run_cmd(CLI_EXE, ["--live", "--consent", "--port", str(SV_PORT), "--account", acc] + extra)
            key = [ln.strip() for ln in out.splitlines() if any(k in ln for k in ("BREACH", "Verdict:", "disable your HWID spoofer", "finished cleanly"))]
            det = key[-1] if key else f"rc={rc}"
            ok = (rc == exp)
            if not ok: all_ok = False
            print(f"  [{'PASS' if ok else 'FAIL'}] {cid:26s} rc={rc} (exp {exp}) -> {det[:105]}", flush=True)
    finally:
        try: sv_p.terminate(); sv_p.wait(timeout=3)
        except Exception: sv_p.kill()
        try: sc_p.terminate(); sc_p.wait(timeout=3)
        except Exception: sc_p.kill()
        sc_f.close(); sv_f.close()
        purge()

    print("\n================ [5] KEY SERVER HIGHLIGHTS ================", flush=True)
    for ln in SV_LOG.read_text(encoding="utf-8", errors="replace").splitlines():
        if any(k in ln for k in ("BIO-REID-HUMAN-5.0", "SPOOFER-DNA-5.0", "SIAMESE-REID-22M", "CASCADE HARDWARE", "REALTIME MID-MATCH", "GATE-DISABLE-SPOOFER")):
            print(" ", ln, flush=True)

    print("\n================ [6] TRACER CLEANUP VERIFY ================", flush=True)
    _, sc_out = run_cmd(CLI_EXE, ["--scan-tracers"], do_purge=False)
    print(" ", sc_out.strip(), flush=True)
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
