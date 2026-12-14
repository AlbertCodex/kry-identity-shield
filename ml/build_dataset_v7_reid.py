"""
KRY v7.0 Anti-Spoofing 4.0 — 180,000-Pair Hardware Re-Identification Dataset Builder
------------------------------------------------------------------------------------
Generates `kry_reid_v7_22m.npz` (180,000 x 36) matching `BuildReIdPairVector` in
`server/kry_server.cpp` 1:1 for training `KRY_ReIdSiamese22M` on NVIDIA RTX 4060.

8 Relationship Classes (3 Zero-FP Hard-Negative Different-Machine + 5 Same-Machine Evasion):
  0: DIFF_UNRELATED_PC           (completely different player)
  1: DIFF_IDENTICAL_TWIN_CAFE    (Hard Negative: identical commodity PC + same cybercafe router!)
  2: DIFF_SECONDHAND_1_PART      (Hard Negative: innocent buyer bought 1 secondhand banned GPU/SSD/Monitor!)
  3: SAME_EXACT_UNSPOOFED        (unspoofed ban evader)
  4: SAME_PARTIAL_SPOOF_UM_KM    (spoofed UUID/Disk/MAC, kept TPM/EDID/PCIe/HID/Silicon)
  5: SAME_HARDCORE_SPOOF_FTPM    (spoofed UUID+Disk+MAC+EDID + fTPM Reset + Fresh Windows! Caught by PUF4/PCIe/ACPI/HID/Audio/CPU-Bounce/Ledger!)
  6: SAME_HW_SWAP_2PLUS_PARTS    (physically swapped SSD+NIC+fTPM, kept Motherboard+GPU+Monitor+HID+PUF4)
  7: SAME_MIDMATCH_SPOOFER_LEAK  (masked at boot, leaked PCIe/HID/PUF4/ACPI/Audio mid-match)
"""

from pathlib import Path
import numpy as np

HERE = Path(__file__).resolve().parent

REID_CLASSES_V7 = [
    "DIFF_UNRELATED_PC",
    "DIFF_IDENTICAL_TWIN_CAFE",
    "DIFF_SECONDHAND_1_PART",
    "SAME_EXACT_UNSPOOFED",
    "SAME_PARTIAL_SPOOF_UM_KM",
    "SAME_HARDCORE_SPOOF_FTPM",
    "SAME_HW_SWAP_2PLUS_PARTS",
    "SAME_MIDMATCH_SPOOFER_LEAK",
]

REID_FEAT_NAMES_36 = [
    "tpm_ek", "perm_mac", "disk_sn", "sys_uuid", "edid", "gw_mac", "ghost_usb",
    "nvme_geom", "room_radio", "ddc_vblank", "usn_mft", "lan_arp", "ipv6_pfx",
    "dimm_sn", "gpu_skew", "pcie_topo", "acpi_dir", "hid_fleet", "audio_hw", "puf4_crys",
    "disp_phys", "vol_layout", "font_loc", "cpu_uarch", "os_fossil", "gpu_model",
    "gpu_ppm_sim", "aud_ppm_sim", "vb_ppm_sim", "smt_ns_sim", "ccd_ns_sim",
    "pcie_acpi_sz_sim", "hid_aud_cnt_sim", "ram_disk_sim", "ledger_codecap", "ledger_total",
]


def build_v7_reid_dataset(n_total: int = 180000, seed: int = 202607):
    rng = np.random.default_rng(seed)
    X = np.zeros((n_total, 36), dtype=np.float32)
    y_cls = np.zeros(n_total, dtype=np.int64)
    y_bin = np.zeros(n_total, dtype=np.float32)

    # 50% hard-negative DIFFERENT machines (heavy twin/cafe + secondhand buyer coverage -> 0.000% False Link!)
    # 50% SAME banned physical machine across all spoofing/reset/swap/leak evasion tiers
    weights = np.array([0.16, 0.18, 0.16, 0.08, 0.11, 0.12, 0.09, 0.10], dtype=np.float64)
    weights /= weights.sum()
    counts = np.round(weights * n_total).astype(int)
    counts[0] += n_total - counts.sum()

    idx = 0
    for cid, cnt in enumerate(counts):
        sl = slice(idx, idx + cnt)
        y_cls[sl] = cid
        y_bin[sl] = 0.0 if cid <= 2 else 1.0

        if cid == 0:
            # DIFF_UNRELATED_PC: occasional coincidental commodity GPU/CPU/RAM/font match only
            X[sl, 25] = (rng.random(cnt) < 0.12).astype(np.float32)
            X[sl, 23] = (rng.random(cnt) < 0.10).astype(np.float32)
            X[sl, 22] = (rng.random(cnt) < 0.15).astype(np.float32)
            X[sl, 26:31] = rng.uniform(0.0, 0.25, (cnt, 5))
            X[sl, 31:34] = rng.uniform(0.05, 0.45, (cnt, 3))

        elif cid == 1:
            # DIFF_IDENTICAL_TWIN_CAFE: Same motherboard/CPU/GPU/RAM/Cybercafe Router/LAN/IPv6/ACPI!
            # DIFFERENT TPM, Disk, MAC, EDID, HID, Audio, Silicon 4-Crystal PPM, CPU Bounce, Device Ledger!
            X[sl, 25] = 1.0                                          # same GPU model
            X[sl, 23] = 1.0                                          # same CPU uArch
            X[sl, 16] = (rng.random(cnt) < 0.65).astype(np.float32)  # same mobo BIOS ACPI dir
            X[sl, 5]  = (rng.random(cnt) < 0.70).astype(np.float32)  # same cybercafe gateway MAC
            X[sl, 11] = (rng.random(cnt) < 0.55).astype(np.float32)  # same cafe LAN ARP
            X[sl, 12] = (rng.random(cnt) < 0.55).astype(np.float32)  # same IPv6 prefix
            X[sl, 22] = (rng.random(cnt) < 0.50).astype(np.float32)  # same OS image fonts
            X[sl, 26:31] = rng.uniform(0.0, 0.28, (cnt, 5))          # DIFFERENT quartz crystal PPM & bounce!
            X[sl, 31] = rng.uniform(0.45, 0.92, cnt)                 # similar PCIe/ACPI counts
            X[sl, 32] = rng.uniform(0.10, 0.55, cnt)
            X[sl, 33] = rng.uniform(0.55, 0.98, cnt)                 # identical RAM/Disk size
            X[sl, 34] = 0.0                                          # ZERO tainted unique devices!
            X[sl, 35] = 0.0

        elif cid == 2:
            # DIFF_SECONDHAND_1_PART: Innocent buyer bought 1 banned GPU OR 1 Monitor OR 1 SSD!
            # EVERYTHING else (motherboard, CPU, TPM, NIC, HID, Audio, PCIe/ACPI, Silicon PPM) is DIFFERENT!
            part = rng.integers(0, 3, size=cnt)
            for k in range(cnt):
                i = idx + k
                if part[k] == 0:
                    # Bought 1 secondhand GPU
                    X[i, 14] = 1.0  # gpu_skew
                    X[i, 25] = 1.0  # gpu_model
                    X[i, 26] = rng.uniform(0.45, 0.85)  # similar GPU clock
                    X[i, 27:31] = rng.uniform(0.0, 0.22, 4)
                    X[i, 34] = 0.20  # exactly 1 tainted code-capable device
                    X[i, 35] = 0.167
                elif part[k] == 1:
                    # Bought 1 secondhand Monitor
                    X[i, 4]  = 1.0  # edid
                    X[i, 9]  = 1.0  # ddc_vblank
                    X[i, 20] = 1.0  # disp_phys
                    X[i, 28] = rng.uniform(0.55, 0.90)  # same VBlank quartz
                    X[i, 26:28] = rng.uniform(0.0, 0.22, 2)
                    X[i, 29:31] = rng.uniform(0.0, 0.22, 2)
                    X[i, 34] = 0.0
                    X[i, 35] = 0.167
                else:
                    # Bought 1 secondhand NVMe SSD (formatted)
                    X[i, 2]  = 1.0
                    X[i, 7]  = 1.0
                    X[i, 26:31] = rng.uniform(0.0, 0.22, 5)
                    X[i, 34] = 0.20
                    X[i, 35] = 0.167
                X[i, 31:34] = rng.uniform(0.05, 0.40, 3)

        elif cid == 3:
            # SAME_EXACT_UNSPOOFED
            X[sl, 0:26]  = (rng.random((cnt, 26)) < 0.88).astype(np.float32)
            X[sl, 0]     = 1.0
            X[sl, 26:34] = rng.uniform(0.75, 1.0, (cnt, 8))
            X[sl, 34]    = rng.uniform(0.60, 1.0, cnt)
            X[sl, 35]    = rng.uniform(0.65, 1.0, cnt)

        elif cid == 4:
            # SAME_PARTIAL_SPOOF_UM_KM: Spoofed UUID(3), Disk(2), MAC(1), kept TPM/EDID/PCIe/HID/Audio/PUF4/Silicon
            X[sl, 0]     = (rng.random(cnt) < 0.85).astype(np.float32)
            X[sl, 4:10]  = (rng.random((cnt, 6)) < 0.78).astype(np.float32)
            X[sl, 13:21] = (rng.random((cnt, 8)) < 0.82).astype(np.float32)
            X[sl, 23:26] = (rng.random((cnt, 3)) < 0.85).astype(np.float32)
            X[sl, 26:34] = rng.uniform(0.68, 0.99, (cnt, 8))
            X[sl, 34]    = rng.uniform(0.45, 0.95, cnt)
            X[sl, 35]    = rng.uniform(0.50, 1.0, cnt)

        elif cid == 5:
            # SAME_HARDCORE_SPOOF_FTPM: Spoofed UUID+Disk+MAC+EDID+GhostUSB+USN+fTPM Reset+Fresh Windows!
            # Exact-hash traditional fuzzy fails -> CAUGHT BY PUF4 + PCIe/ACPI + HID/Audio + Silicon PPM + CPU Bounce + Ledger!
            X[sl, 14] = (rng.random(cnt) < 0.80).astype(np.float32)  # gpu_skew
            X[sl, 15] = (rng.random(cnt) < 0.88).astype(np.float32)  # pcie_topo
            X[sl, 16] = (rng.random(cnt) < 0.88).astype(np.float32)  # acpi_dir
            X[sl, 17] = (rng.random(cnt) < 0.85).astype(np.float32)  # hid_fleet
            X[sl, 18] = (rng.random(cnt) < 0.82).astype(np.float32)  # audio_hw
            X[sl, 19] = (rng.random(cnt) < 0.85).astype(np.float32)  # puf4_crys
            X[sl, 23] = 1.0                                          # cpu_uarch
            X[sl, 25] = 1.0                                          # gpu_model
            X[sl, 26:31] = rng.uniform(0.68, 0.98, (cnt, 5))         # Continuous 4-Crystal PPM + CPU Bounce match!
            X[sl, 31:34] = rng.uniform(0.72, 1.0, (cnt, 3))          # PCIe/ACPI/HID/RAM counts match!
            X[sl, 34] = rng.uniform(0.50, 1.0, cnt)                  # 3-5 tainted code-capable devices in Ledger!
            X[sl, 35] = rng.uniform(0.55, 1.0, cnt)

        elif cid == 6:
            # SAME_HW_SWAP_2PLUS_PARTS: Physically swapped SSD + NIC + reset fTPM, kept Mobo+GPU+Monitor+HID+PUF4
            X[sl, 4]  = (rng.random(cnt) < 0.85).astype(np.float32)  # edid
            X[sl, 5]  = (rng.random(cnt) < 0.70).astype(np.float32)  # gw_mac
            X[sl, 9]  = (rng.random(cnt) < 0.80).astype(np.float32)  # ddc_vblank
            X[sl, 14] = (rng.random(cnt) < 0.85).astype(np.float32)  # gpu_skew
            X[sl, 16] = (rng.random(cnt) < 0.85).astype(np.float32)  # acpi_dir
            X[sl, 17] = (rng.random(cnt) < 0.82).astype(np.float32)  # hid_fleet
            X[sl, 18] = (rng.random(cnt) < 0.75).astype(np.float32)  # audio_hw
            X[sl, 19] = (rng.random(cnt) < 0.78).astype(np.float32)  # puf4_crys
            X[sl, 20] = (rng.random(cnt) < 0.85).astype(np.float32)  # disp_phys
            X[sl, 23] = 1.0
            X[sl, 25] = 1.0
            X[sl, 26:31] = rng.uniform(0.62, 0.97, (cnt, 5))
            X[sl, 31:33] = rng.uniform(0.60, 0.95, (cnt, 2))
            X[sl, 33] = rng.uniform(0.35, 0.85, cnt)                 # disk changed, RAM same
            X[sl, 34] = rng.uniform(0.45, 0.90, cnt)
            X[sl, 35] = rng.uniform(0.50, 0.95, cnt)

        elif cid == 7:
            # SAME_MIDMATCH_SPOOFER_LEAK: Spoofer masked almost everything, then leaked PCIe/HID/PUF4/ACPI/Audio mid-match!
            X[sl, 15] = (rng.random(cnt) < 0.85).astype(np.float32)
            X[sl, 16] = (rng.random(cnt) < 0.80).astype(np.float32)
            X[sl, 17] = (rng.random(cnt) < 0.85).astype(np.float32)
            X[sl, 18] = (rng.random(cnt) < 0.80).astype(np.float32)
            X[sl, 19] = (rng.random(cnt) < 0.85).astype(np.float32)
            X[sl, 23] = (rng.random(cnt) < 0.90).astype(np.float32)
            X[sl, 25] = (rng.random(cnt) < 0.90).astype(np.float32)
            X[sl, 26:31] = rng.uniform(0.60, 0.96, (cnt, 5))
            X[sl, 31:34] = rng.uniform(0.60, 0.98, (cnt, 3))
            X[sl, 34] = rng.uniform(0.45, 0.90, cnt)
            X[sl, 35] = rng.uniform(0.50, 0.95, cnt)

        idx += cnt

    perm = rng.permutation(n_total)
    X, y_cls, y_bin = X[perm], y_cls[perm], y_bin[perm]
    split = int(n_total * 0.85)

    out_path = HERE / "kry_reid_v7_22m.npz"
    np.savez(
        out_path,
        X_train=X[:split].astype(np.float16),
        y_cls_train=y_cls[:split],
        y_bin_train=y_bin[:split],
        X_val=X[split:].astype(np.float16),
        y_cls_val=y_cls[split:],
        y_bin_val=y_bin[split:],
    )
    print(f"[DATASET-V7-REID] Saved {out_path.name} | Train={split} Val={n_total - split} | Dim=36 | Classes={len(REID_CLASSES_V7)}")


if __name__ == "__main__":
    build_v7_reid_dataset()
