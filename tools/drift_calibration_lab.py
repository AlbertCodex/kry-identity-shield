"""
KRY Anti-Spoofing 5.5 - Real-World Physics Drift & Load Calibration Lab (Front 1)
---------------------------------------------------------------------------------
Measures real stability of KRY_AntiSpoof.dll Ring-3 hardware & silicon anchors on THIS PC across:
  - Phase A: Idle Baseline (3 samples)
  - Phase B: Heavy Background CPU + Disk I/O Stress (3 samples)
Verifies invariance of structural anchors & computes empirical sigma bounds -> calibration_profile.json.
"""

import json
import math
import os
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bindings" / "python"))
from kry_antispoof import KryAntiSpoofClient


def cpu_disk_burner(stop_evt: threading.Event):
    tmp = Path(tempfile.gettempdir()) / "kry_drift_stress_io.tmp"
    payload = os.urandom(4 * 1024 * 1024)
    x = 1.0001
    while not stop_evt.is_set():
        for _ in range(150000):
            x = (x * 1.000003) % 997.0
        try:
            tmp.write_bytes(payload)
            _ = tmp.read_bytes()
        except OSError:
            pass
    try:
        if tmp.exists():
            tmp.unlink()
    except OSError:
        pass


def stats(vals: list[float]) -> dict:
    mean = sum(vals) / len(vals)
    var = sum((v - mean) ** 2 for v in vals) / max(1, len(vals))
    return {"min": round(min(vals), 2), "mean": round(mean, 2), "max": round(max(vals), 2), "std": round(math.sqrt(var), 2)}


def main():
    cli = KryAntiSpoofClient()
    idle_samples, load_samples = [], []

    print("[DRIFT-LAB] Phase A: Sampling 3x IDLE baseline via KRY_AntiSpoof.dll...", flush=True)
    for i in range(3):
        s = cli.collect_audit()
        idle_samples.append(s)
        print(f"  IDLE #{i+1}: Trust={s['trustScore']} DRAM={s['dramRowNs']}ns NVMe={s['nvme4kP50Us']}us PCIe={s['pcieSlots']} ACPI={s['acpiTables']} Tokens={s['deviceTokens']}", flush=True)

    print("[DRIFT-LAB] Phase B: Spawning 4x CPU+Disk Stress Workers & sampling 3x UNDER LOAD...", flush=True)
    stop_evt = threading.Event()
    threads = [threading.Thread(target=cpu_disk_burner, args=(stop_evt,), daemon=True) for _ in range(4)]
    for t in threads:
        t.start()
    time.sleep(0.5)
    try:
        for i in range(3):
            s = cli.collect_audit()
            load_samples.append(s)
            print(f"  LOAD #{i+1}: Trust={s['trustScore']} DRAM={s['dramRowNs']}ns NVMe={s['nvme4kP50Us']}us PCIe={s['pcieSlots']} ACPI={s['acpiTables']} Tokens={s['deviceTokens']}", flush=True)
    finally:
        stop_evt.set()
        for t in threads:
            t.join(timeout=2.0)

    all_s = idle_samples + load_samples
    struct_stable = (
        len({s["pcieSlots"] for s in all_s}) == 1 and
        len({s["acpiTables"] for s in all_s}) == 1 and
        len({s["hidFleet"] for s in all_s}) == 1 and
        len({s["audioHw"] for s in all_s}) == 1 and
        len({s["tpmPresent"] for s in all_s}) == 1 and
        all(s["spooferDetected"] == 0 for s in all_s)
    )
    dram_idle = stats([s["dramRowNs"] for s in idle_samples])
    dram_load = stats([s["dramRowNs"] for s in load_samples])
    nvme_idle = stats([s["nvme4kP50Us"] for s in idle_samples])
    nvme_load = stats([s["nvme4kP50Us"] for s in load_samples])

    cal = {
        "structural_100pct_invariant": struct_stable,
        "zero_false_spoofer_under_load": all(s["spooferDetected"] == 0 for s in all_s),
        "min_trust_under_load": min(s["trustScore"] for s in all_s),
        "dram_row_ns": {"idle": dram_idle, "heavy_load": dram_load, "recommended_sigma_ns": max(4.0, round(max(dram_idle["std"], dram_load["std"]) * 2.5, 2))},
        "nvme_4k_p25_us": {"idle": nvme_idle, "heavy_load": nvme_load, "recommended_sigma_us": max(35.0, round(max(nvme_idle["std"], nvme_load["std"]) * 2.5, 2))},
    }
    out_p = ROOT / "tools" / "calibration_profile.json"
    out_p.write_text(json.dumps(cal, indent=2), encoding="utf-8")
    print(f"[DRIFT-LAB] Saved {out_p} -> StructuralInvariant={struct_stable} | MinTrust={cal['min_trust_under_load']}/100", flush=True)
    print(json.dumps(cal, indent=2), flush=True)


if __name__ == "__main__":
    main()
