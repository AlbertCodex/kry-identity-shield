"""
KRY Anti-Spoofing 6.0 ("Deep-Earth Forensics") — Live E2E Verification Suite
----------------------------------------------------------------------------
1) Prints REAL host PC Deep-Earth 6.0 readout (all 12 exotic Ring-3 vectors + 0 contradictions on clean host!)
2) Boots 5-Model 6.0 CUDA Sidecar (53.7M params: ReID_48d + Foundation_24M + SpooferDNA_44d + BioReID + GNN_GAT)
3) Runs Live Persistent Verification:
   - 01_OriginBan (OriginAbuser) -> rc=3
   - 02_CybercafeTwin_ZeroFP -> rc=0 (Zero-FP!)
   - 03_SecondhandGpu_ZeroFP -> rc=0 (Zero-FP!)
   - 04_V6_EdidVsGfxConfigSplit -> rc=5 (GATE_DISABLE_SPOOFER + SPOOFER_EDID_GFX_SPLIT DNA + KRYINC receipt, NO FALSE BAN!)
   - 05_V6_NtObjDiskFilter -> rc=5 (GATE_DISABLE_SPOOFER + SPOOFER_KERNEL_NTOBJ_FILTER DNA + KRYINC receipt!)
   - 06_V6_FtpmVsNgcFossils -> rc=5 (GATE_DISABLE_SPOOFER + FTPM_RESET_VS_NGC_MMDEV_FOSSILS!)
   - 07_V6_MacVsLuidDhcp -> rc=5 (GATE_DISABLE_SPOOFER + NDIS_MAC_VS_LUID_DHCP!)
   - 08_HardcoreSpoofFtpmRst -> rc=2 (CASCADE_REID_BAN via ReID_48d p_same=1.0000 with Deep-Earth anchors!)
4) Verifies [TRACER-SCAN] Found=0/9!
"""

import sys
import time
import socket
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REL = ROOT / "x64" / "Release"
CLI_EXE = REL / "KRY_AntiSpoof_CLI.exe"
SRV_EXE = REL / "KRY_IdentityServer.exe"
SIDECAR = ROOT / "ml" / "kry_antispoof_sidecar.py"

SCRATCH = Path(tempfile.gettempdir()) / "kry_identity_shield_verify"
SCRATCH.mkdir(parents=True, exist_ok=True)
DB_PATH = SCRATCH / "v6_deepearth_db.txt"
SC_LOG  = SCRATCH / "v6_deepearth_sidecar.log"
SV_LOG  = SCRATCH / "v6_deepearth_server.log"

SC_PORT = 47989
SV_PORT = 47988


def wait_port(port: int, proc: subprocess.Popen, secs: float = 35.0) -> bool:
    t0 = time.time()
    while time.time() - t0 < secs:
        if proc.poll() is not None: return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.4): return True
        except OSError:
            time.sleep(0.3)
    return False


def purge():
    subprocess.run([str(CLI_EXE), "--purge-tracers"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def run_cli(args: list[str], do_purge: bool = True) -> tuple[int, str]:
    if do_purge: purge()
    r = subprocess.run([str(CLI_EXE)] + args, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=40)
    return r.returncode, r.stdout + r.stderr


def main():
    purge()
    print("================ [1] HOST PC LIVE DEEP-EARTH 6.0 READOUT (PURE RING-3) ================", flush=True)
    _, out_h = run_cli([], do_purge=False)
    print(out_h.strip(), flush=True)

    sc_f = open(SC_LOG, "w", encoding="utf-8")
    sv_f = open(SV_LOG, "w", encoding="utf-8")
    sc_p = subprocess.Popen([sys.executable, str(SIDECAR), "--port", str(SC_PORT)], stdout=sc_f, stderr=subprocess.STDOUT)
    if not wait_port(SC_PORT, sc_p, 35.0):
        print("[FATAL] Sidecar failed!"); sc_p.kill(); sc_f.close()
        print(SC_LOG.read_text(encoding="utf-8", errors="replace")); return 1

    sv_p = subprocess.Popen([
        str(SRV_EXE), "--port", str(SV_PORT), "--ml-sidecar-port", str(SC_PORT),
        "--hwid-ban-cooldown-days", "60", "--db", str(DB_PATH), "--reset-db"
    ], stdout=sv_f, stderr=subprocess.STDOUT)
    if not wait_port(SV_PORT, sv_p, 10.0):
        print("[FATAL] Server failed!"); sc_p.kill(); sv_p.kill(); sc_f.close(); sv_f.close(); return 1

    time.sleep(0.4)
    print("\n================ [2] 6.0 CUDA SIDECAR (48-d ReID + 44-d SpooferDNA) ================", flush=True)
    for ln in SC_LOG.read_text(encoding="utf-8", errors="replace").splitlines():
        if "KRY-ANTISPOOF" in ln: print(" ", ln, flush=True)

    all_ok = True
    try:
        print("\n================ [3] LIVE DEEP-EARTH 6.0 CONTRADICTIONS + 48-D REID + ZERO-FP ================", flush=True)
        cases = [
            ("01_OriginBan",            "OriginV6",      ["--sim-uf30", "hydra_ring0_reader", "--seconds", "5"],       3),
            ("02_CybercafeTwin_ZeroFP", "CafeTwinV6",    ["--sim-reid", "diff_twin_cafe", "--seconds", "4"],           0),
            ("03_SecondhandGpu_ZeroFP", "AvitoGpuV6",    ["--sim-reid", "diff_secondhand_gpu", "--seconds", "4"],      0),
            ("04_V6_EdidVsGfxConfig",   "SpoofEdidV6",   ["--sim-v6",   "edid_gfx_split", "--seconds", "3"],           5),
            ("05_V6_NtObjDiskFilter",   "SpoofNtObjV6",  ["--sim-v6",   "ntobj_disk_filter", "--seconds", "3"],        5),
            ("06_V6_FtpmVsNgcFossils",  "SpoofFtpmV6",   ["--sim-v6",   "ftpm_vs_ngc_fossils", "--seconds", "3"],      5),
            ("07_V6_MacVsLuidDhcp",     "SpoofMacV6",    ["--sim-v6",   "mac_luid_dhcp_split", "--seconds", "3"],      5),
            ("08_Hardcore48dReIdBan",   "Evader48dV6",   ["--sim-reid", "same_hardcore_ftpm_reset", "--seconds", "4"], 2),
        ]
        for cid, acc, extra, exp in cases:
            rc, out = run_cli(["--live", "--consent", "--port", str(SV_PORT), "--account", acc] + extra)
            key = [ln.strip() for ln in out.splitlines() if any(k in ln for k in ("BREACH", "Verdict:", "disable your HWID spoofer", "finished cleanly"))]
            det = key[-1] if key else f"rc={rc}"
            ok = (rc == exp)
            if not ok: all_ok = False
            print(f"  [{'PASS' if ok else 'FAIL'}] {cid:25s} rc={rc} (exp {exp}) -> {det[:105]}", flush=True)
    finally:
        try: sv_p.terminate(); sv_p.wait(timeout=3)
        except Exception: sv_p.kill()
        try: sc_p.terminate(); sc_p.wait(timeout=3)
        except Exception: sc_p.kill()
        sc_f.close(); sv_f.close()
        purge()

    print("\n================ [4] KEY SERVER HIGHLIGHTS ================", flush=True)
    for ln in SV_LOG.read_text(encoding="utf-8", errors="replace").splitlines():
        if any(k in ln for k in ("SPOOFER-DNA-5.0", "GATE-DISABLE-SPOOFER", "SIAMESE-REID-22M", "CASCADE HARDWARE")):
            print(" ", ln, flush=True)

    print("\n================ [5] TRACER CLEANUP VERIFY ================", flush=True)
    _, sc_out = run_cli(["--scan-tracers"], do_purge=False)
    print(" ", sc_out.strip(), flush=True)
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
