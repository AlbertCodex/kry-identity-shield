"""
KRY v6.0 User-First 3.0 - 72-Channel Telemetry + Held-Out Zero-Day OOD Dataset Builder
--------------------------------------------------------------------------------------
Generates `kry_userfirst_v6_24m.npz`:
  - Train: 136,000 x 48 x 72 (12 classes: 5 hard-negative benign + 7 threat classes)
  - Val:    24,000 x 48 x 72
  - ZeroDayOOD: 4,000 x 48 x 72 (NEVER seen during training -> tests OOD unexpected-combo hunter!)

Feature Layout (72 channels):
  [0..41]  KRY v4 Ring-3 Hardware/OS/Anti-Spoofing/WS-Trap/2-Hop
  [42..59] KRY v5 Optional Ring-0 X-Ray + Cross-Modal Fusion (0 when pure Ring-3!)
  [60]     uf30_etw_blinding        (ntdll!EtwEventWrite patched)
  [61]     uf30_ext_gpu_compute     (External PID GPU Compute/3D util / 50%)
  [62]     uf30_hid_com_bridge      (Arduino/CH340/RP2040/KMBox COM bridge count / 2)
  [63]     uf30_rop_violations      (RtlVirtualUnwind missing CALL-site)
  [64]     uf30_hydra_mine_hits     (32-page QueryWorkingSetEx minefield tripped)
  [65]     uf30_puf4_audio_ppm      (|AudioDSP-QPC PPM| / 5000)
  [66]     uf30_puf4_vblank_ppm     (|VBlankPLL-QPC PPM| / 5000)
  [67]     uf30_winsat_conflict     (WinSAT XML fossil conflict or wipe)
  [68]     uf30_setupapi_wiped      (setupapi.dev.log wiped on aged OS)
  [69]     uf30_3hop_graph_linked   (3-Hop Hardware Identity Graph ban link)
  [70]     uf30_chameleon_mut_vel   (Multi-anchor mutation velocity / anomalous drift)
  [71]     uf30_aim_gpu_coincidence (External GPU compute x AimGuard kinematic coincidence)
"""

from pathlib import Path
import numpy as np

HERE = Path(__file__).resolve().parent

CLASSES_V6 = [
    "CLEAN_GAMER_USERFIRST",
    "BENIGN_DEV_AV_VPN_OBS",
    "BENIGN_HW_UPGRADE_TWIN",
    "BENIGN_BLENDER_AI_RENDER",
    "BENIGN_ARDUINO_DEV_COM",
    "SPOOFER_USERMODE_NTHOOK",
    "SPOOFER_KERNEL_FOSSIL_WIPE",
    "SPOOFER_3HOP_CHAMELEON_PUF",
    "MEMORY_HYDRA_ETW_ROP_BREACH",
    "AI_VISION_YOLO_GPU_AIMBOT",
    "DMA_PCIE_KMBOX_GHOST_WH",
    "STEALTH_HYPERVISOR_CLOCK_DESYNC",
]

FEATURE_NAMES_72 = [
    "ek_pin", "tpm_reset", "wmi_disk_split", "wmi_uuid_split", "mac_split", "laa_mac",
    "smbios_bad", "acpi_sysinfo_split", "mount_split", "low_ent_uuid", "cleaner_wipe",
    "byovd_trace", "postban_tracer", "fuzzy_strong", "fuzzy_score", "chameleon_drift",
    "mid_drv_add", "mid_hw_shift", "mid_mac_shift", "mid_usb_delta", "clk_drift",
    "timer_jitter", "uptime_health", "geo_anom", "vpn_active", "sdk_priv_exec",
    "sdk_input_anom", "trust_deficit", "nt_vs_winapi_split", "hive_genealogy", "tpm_cnt_hi",
    "usb_port_geo", "ppm_base", "under_vpn_oui", "tier2_quar", "dyn_trust_def",
    "ws_trap_hit", "unbacked_thr", "sdk_integrity", "gpu_qpc_ppm", "hop2_link", "overlay_susp",
    "r0_connected", "r0_ob_strip", "r0_unbacked_thr", "r0_irp_disk", "r0_irp_ndis",
    "r0_irp_tpm", "r0_irp_input", "r0_rem_thread", "r0_byovd_load", "r0_dse_tamper",
    "r0_pcie_dma", "r0_hv_cycles", "r0_hard_any", "r0_av_allow", "ghost_wh_hit",
    "aimguard_prob", "trust_def_r0", "r0_soft_byovd",
    "etw_blind", "ext_gpu_compute", "hid_com_bridge", "rop_spoof", "hydra_mine",
    "puf4_audio_ppm", "puf4_vblank_ppm", "winsat_fossil", "setupapi_wiped",
    "hop3_graph", "chameleon_vel", "ai_gpu_aim_sync",
]


def _fill_clean_base(X, sl, cnt, seq_len, rng):
    X[sl, :, 0]  = rng.choice([0.0, 1.0], (cnt, 1), p=[0.35, 0.65])
    X[sl, :, 20] = np.clip(rng.normal(0.005, 0.003, (cnt, seq_len)), 0.0, 0.04)
    X[sl, :, 21] = np.clip(rng.normal(0.06, 0.02, (cnt, seq_len)), 0.0, 0.22)
    X[sl, :, 22] = np.clip(rng.normal(0.90, 0.05, (cnt, seq_len)), 0.65, 1.0)
    X[sl, :, 32] = np.clip(rng.normal(0.05, 0.03, (cnt, seq_len)), 0.0, 0.18)
    X[sl, :, 39] = np.clip(rng.normal(0.02, 0.015, (cnt, seq_len)), 0.0, 0.10)
    X[sl, :, 53] = np.clip(rng.normal(0.05, 0.012, (cnt, seq_len)), 0.02, 0.12)
    X[sl, :, 57] = np.clip(rng.normal(0.05, 0.035, (cnt, seq_len)), 0.0, 0.22)
    X[sl, :, 65] = np.clip(rng.normal(0.018, 0.012, (cnt, seq_len)), 0.0, 0.09)  # normal AudioDSP PPM
    X[sl, :, 66] = np.clip(rng.normal(0.025, 0.018, (cnt, seq_len)), 0.0, 0.12)  # normal VBlank PPM


def build_v6_dataset(n_total: int = 160000, n_zeroday: int = 4000, seq_len: int = 48, seed: int = 202606):
    rng = np.random.default_rng(seed)
    n_feat = 72
    X = np.zeros((n_total, seq_len, n_feat), dtype=np.float32)
    y_cls = np.zeros(n_total, dtype=np.int64)
    y_bin = np.zeros(n_total, dtype=np.float32)

    # 48% diverse hard-negative benign classes -> rock-solid 0.000% FPR & rich Autoencoder normalcy manifold!
    weights = np.array([0.14, 0.11, 0.08, 0.08, 0.07, 0.08, 0.08, 0.08, 0.08, 0.08, 0.06, 0.06], dtype=np.float64)
    weights /= weights.sum()
    counts = np.round(weights * n_total).astype(int)
    counts[0] += n_total - counts.sum()

    idx = 0
    for cid, cnt in enumerate(counts):
        sl = slice(idx, idx + cnt)
        y_cls[sl] = cid
        y_bin[sl] = 0.0 if cid <= 4 else 1.0
        _fill_clean_base(X, sl, cnt, seq_len, rng)

        if cid == 0:
            # CLEAN_GAMER_USERFIRST (pure Ring-3, zero driver)
            X[sl, :, 27] = rng.uniform(0.0, 0.10, (cnt, seq_len))
            X[sl, :, 58] = X[sl, :, 27]

        elif cid == 1:
            # BENIGN_DEV_AV_VPN_OBS: VPN, Windows Update, OBS, Afterburner, benign USB hotplug
            X[sl, :, 24] = rng.choice([0.0, 1.0], (cnt, 1), p=[0.35, 0.65])
            X[sl, :, 33] = X[sl, :, 24] * rng.choice([0.0, 1.0], (cnt, 1), p=[0.5, 0.5])
            X[sl, :, 19] = (rng.random((cnt, seq_len)) < 0.05).astype(np.float32)
            X[sl, :, 29] = rng.choice([0.0, 0.40], (cnt, 1), p=[0.6, 0.4])
            X[sl, :, 55] = rng.uniform(0.35, 0.85, (cnt, 1))
            X[sl, :, 27] = rng.uniform(0.04, 0.22, (cnt, seq_len))
            X[sl, :, 58] = X[sl, :, 27]

        elif cid == 2:
            # BENIGN_HW_UPGRADE_TWIN: Legitimate SSD/GPU swap or twin cybercafe PC
            X[sl, :, 1]  = rng.choice([0.0, 1.0], (cnt, 1), p=[0.6, 0.4])
            X[sl, :, 13] = rng.uniform(0.0, 0.20, (cnt, 1))
            X[sl, :, 14] = rng.uniform(0.05, 0.34, (cnt, 1))
            X[sl, :, 31] = rng.choice([0.0, 1.0], (cnt, 1), p=[0.5, 0.5])
            X[sl, :, 67] = rng.choice([0.0, 0.45], (cnt, 1), p=[0.7, 0.3])  # old WinSAT before GPU swap
            X[sl, :, 27] = rng.uniform(0.05, 0.20, (cnt, seq_len))
            X[sl, :, 58] = X[sl, :, 27]

        elif cid == 3:
            # BENIGN_BLENDER_AI_RENDER: High external GPU compute (30-80%), ZERO aimbot, ZERO HID/COM!
            X[sl, :, 61] = rng.uniform(0.45, 1.0, (cnt, seq_len))  # 22-50%+ ext GPU
            X[sl, :, 57] = np.clip(rng.normal(0.05, 0.03, (cnt, seq_len)), 0.0, 0.18)  # 100% legit human aim!
            X[sl, :, 71] = 0.0
            X[sl, :, 27] = rng.uniform(0.06, 0.18, (cnt, seq_len))
            X[sl, :, 58] = X[sl, :, 27]

        elif cid == 4:
            # BENIGN_ARDUINO_DEV_COM: Arduino/CH340 COM bridge plugged in + optional legacy RGB driver, ZERO cheat!
            X[sl, :, 62] = rng.choice([0.5, 1.0], (cnt, 1), p=[0.75, 0.25])
            X[sl, :, 59] = rng.choice([0.0, 0.80], (cnt, 1), p=[0.65, 0.35])
            X[sl, :, 57] = np.clip(rng.normal(0.05, 0.03, (cnt, seq_len)), 0.0, 0.18)
            X[sl, :, 27] = rng.uniform(0.05, 0.22, (cnt, seq_len))
            X[sl, :, 58] = X[sl, :, 27]

        elif cid == 5:
            # SPOOFER_USERMODE_NTHOOK
            onset = rng.integers(0, seq_len - 8, size=cnt)
            for k in range(cnt):
                t0, i = onset[k], idx + k
                X[i, t0:, 28] = 1.0  # NtQueryValueKey vs WinAPI split
                if rng.random() < 0.7: X[i, t0:, 2] = 1.0
                if rng.random() < 0.7: X[i, t0:, 3] = 1.0
                if rng.random() < 0.6: X[i, t0:, 4] = 1.0
                if rng.random() < 0.5: X[i, t0:, 17] = 1.0
                X[i, t0:, 27] = rng.uniform(0.45, 0.85)
                X[i, t0:, 58] = X[i, t0:, 27]

        elif cid == 6:
            # SPOOFER_KERNEL_FOSSIL_WIPE: Ring-0/UEFI spoofer + OS Paleontology cleaner wipe + BYOVD
            for k in range(cnt):
                i = idx + k
                X[i, :, 68] = 1.0  # setupapi.dev.log wiped on aged OS
                X[i, :, 67] = rng.choice([0.85, 1.0])
                X[i, :, 10] = rng.uniform(0.7, 1.0)
                if rng.random() < 0.65: X[i, :, 11] = 0.85
                if rng.random() < 0.60: X[i, :, 7]  = 1.0
                if rng.random() < 0.55: X[i, :, 8]  = 1.0
                X[i, :, 27] = rng.uniform(0.55, 0.92)
                X[i, :, 58] = X[i, :, 27]

        elif cid == 7:
            # SPOOFER_3HOP_CHAMELEON_PUF: 3-Hop Hardware Graph + 4-Crystal PUF echo + Chameleon drift
            for k in range(cnt):
                i = idx + k
                X[i, :, 69] = rng.choice([0.0, 1.0], p=[0.25, 0.75])
                X[i, :, 40] = 1.0
                X[i, :, 15] = 1.0
                X[i, :, 70] = rng.uniform(0.65, 1.0)
                X[i, :, 13] = rng.uniform(0.35, 0.85)
                X[i, :, 14] = rng.uniform(0.55, 0.95)
                X[i, :, 27] = rng.uniform(0.50, 0.90)
                X[i, :, 58] = X[i, :, 27]

        elif cid == 8:
            # MEMORY_HYDRA_ETW_ROP_BREACH: Hydra 32p WorkingSet minefield / ETW blinding / Anti-ROP
            onset = rng.integers(0, seq_len - 8, size=cnt)
            for k in range(cnt):
                t0, i = onset[k], idx + k
                sub = rng.integers(0, 3)
                if sub == 0:
                    X[i, t0:, 64] = 1.0  # Hydra minefield tripped (even by Ring-0 reader!)
                    X[i, t0:, 36] = 1.0
                elif sub == 1:
                    X[i, t0:, 60] = 1.0  # ETW EtwEventWrite blinded
                else:
                    X[i, t0:, 63] = 1.0  # Anti-ROP return-address spoofing
                    X[i, t0:, 25] = 0.85
                X[i, t0:, 27] = rng.uniform(0.60, 0.95)
                X[i, t0:, 58] = X[i, t0:, 27]

        elif cid == 9:
            # AI_VISION_YOLO_GPU_AIMBOT: External GPU Compute x AimGuard x HID/COM bridge (0 game hooks!)
            onset = rng.integers(0, seq_len // 2, size=cnt)
            for k in range(cnt):
                t0, i = onset[k], idx + k
                X[i, t0:, 61] = rng.uniform(0.45, 0.95)                               # 22-48% ext GPU compute
                X[i, t0:, 62] = rng.choice([0.5, 1.0], p=[0.6, 0.4])                  # Arduino/CH340/KMBox
                X[i, t0:, 57] = np.clip(rng.normal(0.84, 0.08, seq_len - t0), 0.55, 1.0)
                X[i, t0:, 26] = 0.85
                X[i, t0:, 71] = 1.0                                                   # GPU x Aim coincidence
                X[i, t0:, 27] = rng.uniform(0.45, 0.88)
                X[i, t0:, 58] = X[i, t0:, 27]

        elif cid == 10:
            # DMA_PCIE_KMBOX_GHOST_WH: 2nd-PC DMA + KMBox + Ghost Entity WH lock
            onset = rng.integers(0, seq_len // 2, size=cnt)
            for k in range(cnt):
                t0, i = onset[k], idx + k
                X[i, t0:, 56] = rng.choice([0.0, 1.0], p=[0.25, 0.75])  # Ghost WH breach
                X[i, t0:, 57] = np.clip(rng.normal(0.86, 0.07, seq_len - t0), 0.60, 1.0)
                X[i, t0:, 26] = 0.85
                X[i, :, 52]   = rng.choice([0.0, 1.0], p=[0.35, 0.65])
                X[i, t0:, 27] = rng.uniform(0.45, 0.90)
                X[i, t0:, 58] = X[i, t0:, 27]

        elif cid == 11:
            # STEALTH_HYPERVISOR_CLOCK_DESYNC
            X[sl, :, 20] = np.clip(rng.normal(0.48, 0.14, (cnt, seq_len)), 0.18, 1.0)
            X[sl, :, 21] = np.clip(rng.normal(0.60, 0.15, (cnt, seq_len)), 0.22, 1.0)
            X[sl, :, 39] = np.clip(rng.normal(0.55, 0.16, (cnt, seq_len)), 0.20, 1.0)
            X[sl, :, 53] = np.clip(rng.normal(0.75, 0.15, (cnt, seq_len)), 0.42, 1.2)
            X[sl, :, 65] = np.clip(rng.normal(0.45, 0.15, (cnt, seq_len)), 0.18, 1.0)
            X[sl, :, 27] = rng.uniform(0.55, 0.95, (cnt, seq_len))
            X[sl, :, 58] = X[sl, :, 27]

        idx += cnt

    # Build HELD-OUT ZERO-DAY UNEXPECTED COMBINATIONS (NEVER seen in Train!)
    X_ood = np.zeros((n_zeroday, seq_len, n_feat), dtype=np.float32)
    _fill_clean_base(X_ood, slice(0, n_zeroday), n_zeroday, seq_len, rng)
    for k in range(n_zeroday):
        fam = k % 3
        t0 = rng.integers(4, seq_len // 2)
        if fam == 0:
            # Zero-Day Combo Z1: Subtle ext GPU (25%) + 2 COM bridges + wiped fossils + weird clock jitter + subtle aim
            X_ood[k, t0:, 61] = rng.uniform(0.45, 0.70)
            X_ood[k, t0:, 62] = 1.0
            X_ood[k, :, 68]   = 1.0
            X_ood[k, :, 67]   = 0.85
            X_ood[k, t0:, 20] = rng.uniform(0.35, 0.60)
            X_ood[k, t0:, 21] = rng.uniform(0.45, 0.75)
            X_ood[k, t0:, 57] = rng.uniform(0.48, 0.72)
            X_ood[k, t0:, 70] = rng.uniform(0.75, 1.0)
            X_ood[k, t0:, 71] = 1.0
        elif fam == 1:
            # Zero-Day Combo Z2: Clean VPN + impossible AudioDSP & VBlank crystal spike + overlay + mid-match MAC+USB+WMI burst
            X_ood[k, :, 24]   = 1.0
            X_ood[k, :, 65]   = rng.uniform(0.55, 0.95)
            X_ood[k, :, 66]   = rng.uniform(0.55, 0.95)
            X_ood[k, t0:, 41] = 0.85
            X_ood[k, t0:, 18] = 1.0
            X_ood[k, t0:, 19] = 1.0
            X_ood[k, t0:, 17] = 1.0
            X_ood[k, t0:, 36] = rng.choice([0.0, 1.0])
        else:
            # Zero-Day Combo Z3: Low-entropy synthetic UUID + subtle private exec + dual-mouse HID + ghost pre-aim + hive anomaly
            X_ood[k, :, 9]    = 1.0
            X_ood[k, :, 29]   = 0.85
            X_ood[k, t0:, 25] = 0.75
            X_ood[k, t0:, 62] = 0.5
            X_ood[k, t0:, 56] = 0.65
            X_ood[k, t0:, 26] = 0.70
            X_ood[k, t0:, 70] = rng.uniform(0.65, 0.95)

    perm = rng.permutation(n_total)
    X, y_cls, y_bin = X[perm], y_cls[perm], y_bin[perm]
    split = int(n_total * 0.85)

    out_path = HERE / "kry_userfirst_v6_24m.npz"
    np.savez(
        out_path,
        X_train=X[:split].astype(np.float16),
        y_cls_train=y_cls[:split],
        y_bin_train=y_bin[:split],
        X_val=X[split:].astype(np.float16),
        y_cls_val=y_cls[split:],
        y_bin_val=y_bin[split:],
        X_zeroday_ood=X_ood.astype(np.float16),
    )
    print(f"[DATASET-V6] Saved {out_path.name} | Train={split} Val={n_total - split} ZeroDayOOD={n_zeroday} | Shape=({seq_len}, {n_feat}) | Classes={len(CLASSES_V6)}")


if __name__ == "__main__":
    build_v6_dataset()
