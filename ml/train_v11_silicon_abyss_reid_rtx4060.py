"""
KRY Anti-Spoofing 11.0 "Silicon Abyss & OS Archaeology" — 64-d Siamese Re-ID Trainer (RTX 4060 BF16)
====================================================================================================
Upgrades KryReIdSiamese from 48-d -> 64-d (~21.2M params) incorporating all 16 new Stratum 0-3
bare-metal Silicon Abyss & OS Archaeology features [48..63]:
  [48] v11GpuPuf      (Real D3D11 HLSL Compute Shader GPU Silicon PUF)
  [49] v11CpuMcu      (Extended CPUID + BIOS Microcode Update Revision)
  [50] v11CoreMtx     (Pinned Core-to-Core Atomic Cache Interconnect Matrix)
  [51] v11SmbStr      (Non-Serial SMBIOS Structural Invariants Types 0/4/7/8/9/17/19/41)
  [52] v11AcpiFw      (Raw ACPI OEM/FPDT/BGRT/DMAR/TPM2/SSDT Table Archaeology)
  [53] v11TpmCap      (Raw TBS TPM2_GetCapability Vendor+FW+NV Properties)
  [54] v11DispCol     (DXGI_OUTPUT_DESC1 Panel Colorimetry + QueryDisplayConfig Rational Refresh)
  [55] v11BtRad       (Physical Bluetooth Local Radio BTH_ADDR + LMP)
  [56] v11PcieSub     (SetupDi PCIe SUBSYS+REV+LocationPath + USB ContainerID Tree)
  [57] v11MultiDrv    (Multi-Drive Fixed Volumes C:/D:/E: + Alignment + SSD Firmware)
  [58] v11Duid        (RFC 8415 Dhcpv6DUID: OOBE second + original factory MAC!)
  [59] v11NetGrv      (Tcpip + NetBT Historical Adapter GUID Graveyard)
  [60] v11DrvStr      (DriverStore\\FileRepository Geological Stratum)
  [61] v11CbsSrv      (servicing\\Packages + UBR/BuildLabEx Timeline)
  [62] Stratum012_PhysRatio (Unique Bare-Metal Hardware Overlap Ratio)
  [63] Stratum3_OsArchRatio (Un-Cleanable OS Archaeology Overlap Ratio)

Zero-FP Hard Negatives:
  - DIFF_UNRELATED_PC
  - DIFF_IDENTICAL_RETAIL_TWIN (identical motherboard/CPU/GPU model -> shares CpuMcu, SmbStr, AcpiFw, TpmCap, RAM/Disk!)
  - DIFF_SECONDHAND_SINGLE_PART (innocent buyer bought used GPU or SSD -> shares 1-2 hardware tokens only!)
  - DIFF_CYBERCAFE_SAME_LAN (same subnet/router/identical cafe builds, different physical silicon/peripherals/OS!)
Same-PC Evasion Positives:
  - SAME_CLASSIC_SPOOF (spoofed UUID/Disk/MAC, kept TPM/EDID/etc.)
  - SAME_HARDCORE_FTPM_RESET (fTPM reset + spoofed serials + kept topology/Deep-Earth/Silicon)
  - SAME_TIER0_SAME_OS (100% HW masked, OS archaeology + Dhcpv6DUID + DriverStore + Scorched-OS intact)
  - SAME_TIER0_FULL_OS_REINSTALL_SILICON_ABYSS (100% classic HW masked + 100% FRESH Windows reinstall -> caught purely by Stratum 0/1/2 GPU Compute PUF + Core Matrix + Panel Colorimetry + BT Radio + PCIe SUBSYS + Multi-Drive!)
  - SAME_DEEPEARTH_PARTIAL (partial Deep-Earth + Silicon Abyss survivors)
  - SAME_MIDMATCH_LEAK (minimal leak across continuous silicon + Stratum 0/1/2)
"""

import time
from pathlib import Path
import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

from train_rtx4060_v7_reid import KryReIdSiamese22M

CLASSES_V11 = [
    "DIFF_UNRELATED_PC",
    "DIFF_IDENTICAL_RETAIL_TWIN",
    "DIFF_SECONDHAND_SINGLE_PART",
    "DIFF_CYBERCAFE_SAME_LAN",
    "SAME_CLASSIC_SPOOF",
    "SAME_HARDCORE_FTPM_RESET",
    "SAME_TIER0_SAME_OS",
    "SAME_TIER0_FULL_REINSTALL_SILICON",
    "SAME_DEEPEARTH_PARTIAL",
    "SAME_MIDMATCH_LEAK",
]


def sample_pair(cls_id: int, rng: np.random.Generator) -> np.ndarray:
    v = np.zeros(64, dtype=np.float32)
    # Default continuous similarities [26..33]
    v[26:34] = rng.uniform(0.05, 0.35, size=8)
    v[34:36] = 0.0

    if cls_id == 0:  # DIFF_UNRELATED_PC
        if rng.random() < 0.08:
            v[rng.choice([23, 25, 49])] = 1.0
        v[26:34] = rng.uniform(0.05, 0.40, size=8)

    elif cls_id == 1:  # DIFF_IDENTICAL_RETAIL_TWIN (hard negative: same model mobo/CPU/GPU/BIOS!)
        # Commodity model-level features match, physical die / unique peripherals / OS DO NOT!
        for idx in (16, 23, 25, 36, 37, 42, 44, 49, 51, 52, 53):
            if rng.random() < 0.85:
                v[idx] = 1.0
        v[26:34] = rng.uniform(0.45, 0.82, size=8)
        # Crucially: unique physical anchors (GPU die PUF, Core Matrix, Panel Colorimetry, BT MAC, PCIe+USB containers, MultiDrive, OS) are 0!
        if rng.random() < 0.15:
            v[rng.choice([48, 50])] = 1.0  # occasional coarse bucket collision alone must STILL be 0% FP!

    elif cls_id == 2:  # DIFF_SECONDHAND_SINGLE_PART (bought 1 used GPU or SSD from banned PC!)
        part = rng.integers(0, 3)
        if part == 0:  # used GPU
            v[14] = 1.0; v[25] = 1.0; v[36] = 1.0; v[48] = 1.0
            v[34] = 0.20; v[35] = 0.17
        elif part == 1:  # used NVMe SSD
            v[2] = 1.0; v[7] = 1.0; v[47] = 1.0
            v[34] = 0.20; v[35] = 0.17
        else:  # used Monitor or Audio DAC
            v[4] = 1.0; v[9] = 1.0; v[54] = 1.0
            v[35] = 0.17
        v[26:34] = rng.uniform(0.10, 0.45, size=8)

    elif cls_id == 3:  # DIFF_CYBERCAFE_SAME_LAN (same router/ARP/IPv6 + identical cafe PC model!)
        for idx in (5, 11, 12, 16, 23, 25, 49, 51, 52, 53):
            if rng.random() < 0.80:
                v[idx] = 1.0
        v[26:34] = rng.uniform(0.45, 0.80, size=8)

    elif cls_id == 4:  # SAME_CLASSIC_SPOOF (spoofed UUID/Disk/MAC, rest intact)
        for idx in (0, 4, 5, 6, 7, 9, 13, 14, 15, 16, 17, 18, 19, 20, 23, 24, 25):
            if rng.random() < 0.85:
                v[idx] = 1.0
        for idx in range(36, 62):
            if rng.random() < 0.85:
                v[idx] = 1.0
        v[26:34] = rng.uniform(0.75, 0.99, size=8)
        v[34] = rng.uniform(0.40, 1.0); v[35] = rng.uniform(0.50, 1.0)

    elif cls_id == 5:  # SAME_HARDCORE_FTPM_RESET (TPM EK reset + UUID/Disk/MAC/EDID spoofed, deep topology + silicon intact)
        for idx in (15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 47):
            if rng.random() < 0.72:
                v[idx] = 1.0
        for idx in range(48, 62):
            if rng.random() < 0.75:
                v[idx] = 1.0
        v[26:34] = rng.uniform(0.70, 0.98, size=8)
        v[34] = rng.uniform(0.20, 0.80); v[35] = rng.uniform(0.30, 0.90)

    elif cls_id == 6:  # SAME_TIER0_SAME_OS (100% HW masked, ONLY un-reinstalled OS Archaeology + Dhcpv6DUID survive!)
        for idx in (22, 24, 43, 58, 59, 60, 61):
            if rng.random() < 0.88:
                v[idx] = 1.0
        v[58] = 1.0  # Dhcpv6DUID or DriverStore+CBS always anchored
        if rng.random() < 0.5:
            v[60] = 1.0; v[61] = 1.0
        v[26:34] = rng.uniform(0.55, 0.92, size=8)

    elif cls_id == 7:  # SAME_TIER0_FULL_REINSTALL_SILICON (100% classic HW masked + 100% FRESH OS reinstall -> ONLY Stratum 0/1/2 Silicon Abyss!)
        # All classic [0..25], Deep-Earth [36..47], AND OS Archaeology [58..61] are 0!
        # Bare-metal Stratum 0/1/2 physical hardware [48..57] survives full OS reinstall + Tier-0 spoofer!
        phys_pool = [48, 50, 54, 55, 56, 57]
        n_hit = int(rng.integers(4, 7))  # at least 4 of 6 unique bare-metal anchors survive (e.g. GPU PUF + CoreMtx + Colorimetry + PCIe SUBSYS + MultiDrive)
        chosen = rng.choice(phys_pool, size=n_hit, replace=False)
        v[chosen] = 1.0
        # Plus firmware invariants [49, 51, 52, 53]
        for idx in (49, 51, 52, 53):
            if rng.random() < 0.85:
                v[idx] = 1.0
        v[26:34] = rng.uniform(0.40, 0.95, size=8)

    elif cls_id == 8:  # SAME_DEEPEARTH_PARTIAL (Deep-Earth 6.0 survivors + partial v11)
        de_hits = rng.choice(list(range(36, 48)), size=int(rng.integers(5, 10)), replace=False)
        v[de_hits] = 1.0
        v11_hits = rng.choice(list(range(48, 58)), size=int(rng.integers(3, 7)), replace=False)
        v[v11_hits] = 1.0
        v[26:34] = rng.uniform(0.65, 0.97, size=8)

    else:  # SAME_MIDMATCH_LEAK (continuous silicon + 3+ unique Stratum 0/1/2 anchors)
        for idx in (19, 47, 48, 50, 54, 56, 57):
            if rng.random() < 0.72:
                v[idx] = 1.0
        # Ensure at least 3 strong unique anchors
        if v[[19, 48, 50, 54, 55, 56, 57]].sum() < 3:
            v[rng.choice([48, 50, 54, 56, 57], size=3, replace=False)] = 1.0
        v[26:34] = rng.uniform(0.78, 0.99, size=8)

    # Recompute exact summary features [62], [63] matching C++ BuildReIdPairVector
    v[62] = (v[48] + v[50] + v[54] + v[55] + v[56] + v[57]) / 6.0
    v[63] = (v[58] + v[59] + v[60] + v[61]) / 4.0
    return v


def build_dataset(n_total: int, seed: int):
    rng = np.random.default_rng(seed)
    # 50% hard negatives (0..3), 50% positives (4..9)
    probs = np.array([0.14, 0.14, 0.12, 0.10, 0.08, 0.08, 0.08, 0.10, 0.08, 0.08], dtype=np.float64)
    probs /= probs.sum()
    y_cls = rng.choice(len(CLASSES_V11), size=n_total, p=probs).astype(np.int64)
    X = np.stack([sample_pair(int(c), rng) for c in y_cls], axis=0)
    y_bin = (y_cls >= 4).astype(np.float32)
    return torch.from_numpy(X), torch.from_numpy(y_cls), torch.from_numpy(y_bin)


def main():
    t0 = time.perf_counter()
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    X_tr, yc_tr, yb_tr = build_dataset(60000, seed=11001)
    X_va, yc_va, yb_va = build_dataset(10000, seed=11002)

    model = KryReIdSiamese22M(
        num_features=64, num_classes=len(CLASSES_V11),
        d_model=512, nhead=8, dim_ff=2048, layers=6
    ).to(device)
    n_params = sum(p.numel() for p in model.parameters())
    print(f"[TRAIN-V11] KryReIdSiameseV11 (64-d) params={n_params:,} | device={device}", flush=True)

    opt = torch.optim.AdamW(model.parameters(), lr=3e-4, weight_decay=1e-2)
    epochs = 14
    bs = 256
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=epochs)

    best_score = -1.0
    out_path = Path(__file__).resolve().parent / "weights" / "kry_reid_v11_64d_best.pt"
    out_path.parent.mkdir(parents=True, exist_ok=True)

    for ep in range(1, epochs + 1):
        model.train()
        perm = torch.randperm(len(X_tr))
        for i in range(0, len(X_tr), bs):
            idx = perm[i : i + bs]
            xb = X_tr[idx].to(device, non_blocking=True)
            yc = yc_tr[idx].to(device, non_blocking=True)
            yb = yb_tr[idx].to(device, non_blocking=True)
            opt.zero_grad(set_to_none=True)
            with torch.amp.autocast(device_type="cuda", dtype=torch.bfloat16, enabled=(device.type == "cuda")):
                lc, lb, _, _ = model(xb)
                # Asymmetric FP penalty (3.5x on false positives so Twins / 2nd-Hand / Cafe stay 0.000% FP!)
                w_bin = torch.where(yb < 0.5, torch.full_like(yb, 3.5), torch.ones_like(yb))
                loss = F.cross_entropy(lc, yc) + 1.8 * F.binary_cross_entropy_with_logits(lb, yb, weight=w_bin)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            opt.step()
        sched.step()

        model.eval()
        preds_b, preds_c = [], []
        with torch.no_grad():
            for i in range(0, len(X_va), 512):
                xb = X_va[i : i + 512].to(device)
                with torch.amp.autocast(device_type="cuda", dtype=torch.bfloat16, enabled=(device.type == "cuda")):
                    lc, lb, _, _ = model(xb)
                preds_b.append(torch.sigmoid(lb).float().cpu())
                preds_c.append(lc.argmax(-1).cpu())
        pb = torch.cat(preds_b).numpy()
        pc = torch.cat(preds_c).numpy()
        yc_np = yc_va.numpy()
        yb_np = yb_va.numpy()

        neg_mask = yb_np < 0.5
        pos_mask = yb_np >= 0.5
        fp_90 = int(((pb >= 0.90) & neg_mask).sum())
        twin_fp = int(((pb >= 0.90) & (yc_np == 1)).sum())
        sh_fp = int(((pb >= 0.90) & (yc_np == 2)).sum())
        cafe_fp = int(((pb >= 0.90) & (yc_np == 3)).sum())
        tpr_90 = float(((pb >= 0.90) & pos_mask).sum() / max(1, pos_mask.sum()))
        reinst_tpr = float(((pb >= 0.90) & (yc_np == 7)).sum() / max(1, (yc_np == 7).sum()))
        cls_acc = float((pc == yc_np).mean())

        score = tpr_90 + 0.5 * reinst_tpr - 0.05 * fp_90
        if ep in (1, 4, 8, 12, epochs) or score > best_score:
            print(
                f"[Ep {ep:02d}] ClsAcc={cls_acc*100:.2f}% | TPR@0.9={tpr_90*100:.2f}% | "
                f"Tier0_FullReinstall_TPR={reinst_tpr*100:.2f}% | FP@0.9={fp_90} (Twin={twin_fp},2ndHand={sh_fp},Cafe={cafe_fp})",
                flush=True,
            )
        if score > best_score:
            best_score = score
            torch.save({
                "model": model.state_dict(),
                "num_features": 64,
                "num_classes": len(CLASSES_V11),
                "classes": CLASSES_V11,
                "d_model": 512,
                "nhead": 8,
                "dim_ff": 2048,
                "layers": 6,
                "tpr_90": tpr_90,
                "reinst_tpr": reinst_tpr,
                "fp_90": fp_90,
            }, out_path)

    print(f"[DONE] Saved {out_path} in {time.perf_counter()-t0:.1f}s (best_score={best_score:.4f})", flush=True)


if __name__ == "__main__":
    main()
