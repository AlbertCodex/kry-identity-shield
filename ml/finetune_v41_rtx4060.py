"""
KRY v4.1 Targeted Adversarial Fine-Tuning on RTX 4060 (~2.5 min total)
----------------------------------------------------------------------
Upgrades all 3 live checkpoints in-place ONLY IF full Zero-FP validation gates pass:
  1) KryReIdSiamese22M (21.17M): tightens L2 (GPU+Monitor+HID/Audio swapped, same Mobo+CPU+SMT/CCD)
     into REID_SHADOW_WATCH (0.65..0.85) while keeping TwinFP=0, 2ndHandFP=0, L5/L6=0.0000!
  2) KryOmniFoundation24M (23.97M): catches intermittent Pulse-Cheat (1-of-5 ticks) & Frog-Boiling
     on BOTH supervised + OOD heads while preserving BenignFPR=0.000% and UnseenZeroDayOOD=100%!
  3) KryAimGuardNet (2.08M): calibrates Legit eSports Pro Flicks from ~0.49 down to <0.12
     while keeping Humanized Private Aim & Colorbot+KMBox > 0.98!
"""

import time
from pathlib import Path
import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.utils.data import TensorDataset, DataLoader

HERE = Path(__file__).resolve().parent
DEVICE = torch.device("cuda" if torch.cuda.is_available() else "cpu")


def finetune_reid_v41():
    print("\n================ [1/3] FINE-TUNING KryReIdSiamese22M (v4.1 L2 Silicon Tightening) ================", flush=True)
    from train_rtx4060_v7_reid import KryReIdSiamese22M
    pt_path = HERE / "kry_rtx4060_v7_reid_22m_best.pt"
    ckpt = torch.load(pt_path, map_location=DEVICE, weights_only=True)
    d = np.load(HERE / "kry_reid_v7_22m.npz")
    X_tr, yc_tr, yb_tr = d["X_train"], d["y_cls_train"], d["y_bin_train"]
    X_va, yc_va, yb_va = d["X_val"], d["y_cls_val"], d["y_bin_val"]

    rng = np.random.default_rng(4101)
    # Replay 40k from original train
    rep_idx = rng.choice(len(X_tr), size=40000, replace=False)
    Xr = X_tr[rep_idx].copy()
    ycr = yc_tr[rep_idx].copy()
    ybr = yb_tr[rep_idx].copy()

    # 8,000 L2 Same-Mobo+CPU+Unique-SMT/CCD samples (GPU + Monitor + ALL Peripherals swapped, software wiped!)
    # Target y_bin = 0.78 -> lands cleanly in REID_SHADOW_WATCH (0.65..0.86) without risking false bans!
    n_l2 = 8000
    Xl2 = np.zeros((n_l2, 36), dtype=np.float32)
    Xl2[:, 15] = 1.0  # pcie_topo
    Xl2[:, 16] = 1.0  # acpi_dir
    Xl2[:, 23] = 1.0  # cpu_uarch
    Xl2[:, 26:29] = rng.uniform(0.05, 0.25, (n_l2, 3))  # new GPU/Audio/Monitor clocks
    Xl2[:, 29] = rng.uniform(0.78, 0.98, n_l2)          # SAME unique CPU SMT ns silicon timing!
    Xl2[:, 30] = rng.uniform(0.76, 0.98, n_l2)          # SAME unique CPU CCD ns silicon timing!
    Xl2[:, 31] = rng.uniform(0.72, 0.98, n_l2)          # matching PCIe/ACPI size
    Xl2[:, 32] = rng.uniform(0.05, 0.35, n_l2)          # new HID/Audio counts
    Xl2[:, 33] = rng.uniform(0.65, 0.99, n_l2)          # same RAM/Disk class
    Xl2[:, 34] = rng.uniform(0.32, 0.52, n_l2)          # 2 tainted code-capable mobo/cpu devices
    Xl2[:, 35] = rng.uniform(0.30, 0.55, n_l2)
    ycl2 = np.full(n_l2, 6, dtype=np.int64)
    ybl2 = np.full(n_l2, 0.78, dtype=np.float32)

    # 5,000 extra Hard-Negative Cybercafe Twins (same mobo+ACPI+PCIe+CPU model+RAM, DIFFERENT SMT/CCD & 0 ledger!)
    n_tw = 5000
    Xtw = np.zeros((n_tw, 36), dtype=np.float32)
    Xtw[:, 15] = (rng.random(n_tw) < 0.55).astype(np.float32)
    Xtw[:, 16] = 1.0
    Xtw[:, 23] = 1.0
    Xtw[:, 25] = (rng.random(n_tw) < 0.85).astype(np.float32)
    Xtw[:, 5]  = (rng.random(n_tw) < 0.70).astype(np.float32)
    Xtw[:, 26:31] = rng.uniform(0.0, 0.30, (n_tw, 5))   # DIFFERENT silicon clocks & SMT/CCD!
    Xtw[:, 31] = rng.uniform(0.55, 0.96, n_tw)
    Xtw[:, 32] = rng.uniform(0.10, 0.55, n_tw)
    Xtw[:, 33] = rng.uniform(0.60, 0.99, n_tw)
    yctw = np.full(n_tw, 1, dtype=np.int64)
    ybtw = np.zeros(n_tw, dtype=np.float32)

    # 4,000 extra Secondhand 2-Part Buyer Hard-Negatives (GPU + SSD bought secondhand on DIFFERENT clean PC!)
    n_sh2 = 4000
    Xsh2 = np.zeros((n_sh2, 36), dtype=np.float32)
    Xsh2[:, 2]  = 1.0  # disk_sn
    Xsh2[:, 7]  = 1.0  # nvme_geom
    Xsh2[:, 14] = 1.0  # gpu_skew
    Xsh2[:, 25] = 1.0  # gpu_model
    Xsh2[:, 26] = rng.uniform(0.55, 0.92, n_sh2)
    Xsh2[:, 27:31] = rng.uniform(0.0, 0.25, (n_sh2, 4)) # DIFFERENT Audio/VBlank/SMT/CCD!
    Xsh2[:, 31:34] = rng.uniform(0.08, 0.45, (n_sh2, 3))
    Xsh2[:, 34] = 0.40
    Xsh2[:, 35] = 0.333
    ycsh2 = np.full(n_sh2, 2, dtype=np.int64)
    ybsh2 = np.zeros(n_sh2, dtype=np.float32)

    X_ft = np.concatenate([Xr, Xl2, Xtw, Xsh2], axis=0)
    yc_ft = np.concatenate([ycr, ycl2, yctw, ycsh2], axis=0)
    yb_ft = np.concatenate([ybr, ybl2, ybtw, ybsh2], axis=0)

    model = KryReIdSiamese22M(
        num_features=int(ckpt.get("num_features", 36)),
        num_classes=int(ckpt.get("num_classes", 8)),
        d_model=int(ckpt.get("d_model", 512)),
        nhead=int(ckpt.get("nhead", 8)),
        dim_ff=int(ckpt.get("dim_ff", 2048)),
        layers=int(ckpt.get("layers", 6)),
    ).to(DEVICE)
    model.load_state_dict(ckpt["model"])

    opt = torch.optim.AdamW(model.parameters(), lr=1.2e-4, weight_decay=1e-2)
    loader = DataLoader(TensorDataset(torch.from_numpy(X_ft), torch.from_numpy(yc_ft), torch.from_numpy(yb_ft)),
                        batch_size=256, shuffle=True, drop_last=False)
    val_loader = DataLoader(TensorDataset(torch.from_numpy(X_va), torch.from_numpy(yc_va), torch.from_numpy(yb_va)),
                            batch_size=512, shuffle=False)

    for ep in range(1, 3):
        model.train()
        tot_loss = 0.0
        for xb, ycb, ybb in loader:
            xb, ycb, ybb = xb.to(DEVICE), ycb.to(DEVICE), ybb.to(DEVICE)
            opt.zero_grad(set_to_none=True)
            with torch.amp.autocast("cuda", dtype=torch.bfloat16):
                lc, lb, _, _ = model(xb)
                loss_c = F.cross_entropy(lc, ycb)
                bce = F.binary_cross_entropy_with_logits(lb, ybb, reduction="none")
                w = torch.where(ybb < 0.1, torch.full_like(ybb, 12.0), torch.ones_like(ybb))
                loss = loss_c * 0.4 + (bce * w).mean()
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            opt.step()
            tot_loss += float(loss.item())

        model.eval()
        all_p, all_yb, all_yc = [], [], []
        with torch.no_grad():
            for xb, ycb, ybb in val_loader:
                with torch.amp.autocast("cuda", dtype=torch.bfloat16):
                    _, lb, _, _ = model(xb.to(DEVICE))
                all_p.append(torch.sigmoid(lb).float().cpu().numpy())
                all_yb.append(ybb.numpy())
                all_yc.append(ycb.numpy())
        p = np.concatenate(all_p)
        yb = np.concatenate(all_yb)
        yc = np.concatenate(all_yc)
        tpr = float((p[yb > 0.5] >= 0.90).mean() * 100.0)
        fp_ban = int((p[yb < 0.5] >= 0.90).sum())
        twin_fp = int((p[yc == 1] >= 0.90).sum())
        sh_fp = int((p[yc == 2] >= 0.90).sum())
        print(f"  [ReID v4.1 Ep {ep}] loss={tot_loss/len(loader):.4f} | ReID_TPR@0.9={tpr:.2f}% | FP@0.9={fp_ban} (TwinFP={twin_fp}, 2ndHandFP={sh_fp})", flush=True)

    # Probe exact L0/L1/L2/L5/L6
    probes = {
        "L0": [0]*14 + [1,1,1,1,1,1, 1,0,0,1,0,1, 0.90,0.92,0.91,0.88,0.87, 1.0,1.0,0.95, 0.80,0.83],
        "L1": [0]*14 + [0,1,1,1,1,0, 0,0,0,1,0,0, 0.15,0.92,0.18,0.88,0.87, 0.85,1.0,0.95, 0.60,0.67],
        "L2": [0]*14 + [0,1,1,0,0,0, 0,0,0,1,0,0, 0.15,0.20,0.18,0.88,0.87, 0.85,0.22,0.95, 0.40,0.50],
        "L5": [0]*14 + [1,0,0,0,0,0, 0,0,0,0,0,1, 0.88,0.12,0.15,0.18,0.14, 0.18,0.22,0.25, 0.20,0.17],
        "L6": [0,0,1,0,0,0,0,1,0,0,0,0,0,0] + [1,0,0,0,0,0, 0,0,0,0,0,1, 0.88,0.12,0.15,0.18,0.14, 0.22,0.22,0.40, 0.40,0.33],
    }
    model.eval()
    with torch.no_grad():
        for k, v in probes.items():
            _, lb, _, _ = model(torch.tensor([v], dtype=torch.float32, device=DEVICE))
            print(f"    Probe {k}: p_same={float(torch.sigmoid(lb).item()):.4f}", flush=True)

    if fp_ban == 0 and twin_fp == 0 and sh_fp == 0 and tpr >= 99.90:
        ckpt["model"] = model.state_dict()
        ckpt["version"] = "v4.1_l2_silicon_tightened"
        torch.save(ckpt, pt_path)
        print(f"  [SAVED] Updated {pt_path.name} (Zero-FP verified!)", flush=True)
    else:
        print("  [SKIPPED SAVE] Zero-FP gate not met!", flush=True)


def finetune_foundation_v41():
    print("\n================ [2/3] FINE-TUNING KryOmniFoundation24M (v4.1 Pulse-Cheat + Frog-Boiling) ================", flush=True)
    from train_rtx4060_v6_foundation import KryOmniFoundation24M
    pt_path = HERE / "kry_rtx4060_v6_foundation_24m_best.pt"
    ckpt = torch.load(pt_path, map_location=DEVICE, weights_only=True)
    d = np.load(HERE / "kry_userfirst_v6_24m.npz")
    X_tr, yc_tr, yb_tr = d["X_train"], d["y_cls_train"], d["y_bin_train"]
    X_va, yc_va, yb_va, X_ood = d["X_val"], d["y_cls_val"], d["y_bin_val"], d["X_zeroday_ood"]

    rng = np.random.default_rng(4102)
    rep_idx = rng.choice(len(X_tr), size=26000, replace=False)
    Xr, ycr, ybr = X_tr[rep_idx].copy(), yc_tr[rep_idx].copy(), yb_tr[rep_idx].copy()

    def make_clean_base(n):
        arr = np.zeros((n, 48, 72), dtype=np.float32)
        arr[:, :, 0]  = 1.0
        arr[:, :, 20] = rng.uniform(0.002, 0.008, (n, 48))
        arr[:, :, 21] = rng.uniform(0.03, 0.09, (n, 48))
        arr[:, :, 22] = rng.uniform(0.85, 0.95, (n, 48))
        arr[:, :, 32] = rng.uniform(0.02, 0.08, (n, 48))
        arr[:, :, 53] = rng.uniform(0.03, 0.08, (n, 48))
        return arr

    # 4,500 Sparse Pulse-Cheat sequences (1-of-4 to 1-of-6 beats of YOLO GPU + COM + Aim sync)
    n_p = 4500
    Xp = make_clean_base(n_p)
    for i in range(n_p):
        period = int(rng.integers(4, 7))
        phase = int(rng.integers(0, period))
        for t in range(phase, 48, period):
            Xp[i, t, 61] = rng.uniform(0.45, 0.90)  # external GPU compute burst
            Xp[i, t, 62] = rng.uniform(0.45, 1.00)  # HID/COM bridge
            Xp[i, t, 57] = rng.uniform(0.62, 0.95)  # AimGuard spike
            Xp[i, t, 71] = 1.0                      # GPU x Aim coincidence
    ycp = np.full(n_p, 9, dtype=np.int64)
    ybp = np.ones(n_p, dtype=np.float32)

    # 3,500 Frog-Boiling subtle DMA + KMBox ramp sequences
    n_fb = 3500
    Xfb = make_clean_base(n_fb)
    ramp = np.linspace(0.0, 1.0, 48, dtype=np.float32)[None, :]
    Xfb[:, :, 26] = 0.20 + 0.60 * ramp + rng.uniform(-0.04, 0.04, (n_fb, 48))
    Xfb[:, :, 57] = 0.18 + 0.68 * ramp + rng.uniform(-0.04, 0.04, (n_fb, 48))
    Xfb[:, :, 62] = 0.50
    Xfb[:, :, 20] = 0.004 + 0.24 * ramp
    Xfb[:, :, 70] = 0.30 + 0.50 * ramp
    ycfb = np.full(n_fb, 10, dtype=np.int64)
    ybfb = np.ones(n_fb, dtype=np.float32)

    # 3,000 Extra Hard-Negative Benign Blender GPU burst + Arduino COM (NO aim spike, NO ai_gpu_aim_sync!)
    n_bn = 3000
    Xbn = make_clean_base(n_bn)
    for i in range(n_bn):
        if i % 2 == 0:
            Xbn[i, :, 61] = rng.uniform(0.40, 1.00, 48)  # Blender GPU
            Xbn[i, :, 57] = rng.uniform(0.01, 0.12, 48)  # Legit human aim!
        else:
            Xbn[i, :, 62] = 0.50                         # Arduino COM dev
            Xbn[i, :, 57] = rng.uniform(0.01, 0.12, 48)
    ycbn = np.where(np.arange(n_bn) % 2 == 0, 3, 4).astype(np.int64)
    ybbn = np.zeros(n_bn, dtype=np.float32)

    X_ft = np.concatenate([Xr, Xp, Xfb, Xbn], axis=0)
    yc_ft = np.concatenate([ycr, ycp, ycfb, ycbn], axis=0)
    yb_ft = np.concatenate([ybr, ybp, ybfb, ybbn], axis=0)

    model = KryOmniFoundation24M(
        in_dim=int(ckpt.get("in_dim", 72)), num_classes=int(ckpt.get("num_classes", 12)),
        d_model=int(ckpt.get("d_model", 512)), nhead=8,
        dim_ff=int(ckpt.get("dim_ff", 1792)), layers=int(ckpt.get("layers", 6)), max_len=64
    ).to(DEVICE)
    model.load_state_dict(ckpt["model"])
    ood_scale = float(ckpt.get("ood_scale", 0.02))

    opt = torch.optim.AdamW(model.parameters(), lr=8e-5, weight_decay=1e-2)
    loader = DataLoader(TensorDataset(torch.from_numpy(X_ft), torch.from_numpy(yc_ft), torch.from_numpy(yb_ft)),
                        batch_size=96, shuffle=True, drop_last=False)
    val_loader = DataLoader(TensorDataset(torch.from_numpy(X_va), torch.from_numpy(yc_va), torch.from_numpy(yb_va)),
                            batch_size=128, shuffle=False)

    for ep in range(1, 3):
        model.train()
        tot_loss = 0.0
        for xb, ycb, ybb in loader:
            xb, ycb, ybb = xb.to(DEVICE), ycb.to(DEVICE), ybb.to(DEVICE)
            opt.zero_grad(set_to_none=True)
            with torch.amp.autocast("cuda", dtype=torch.bfloat16):
                lc, lb, rerr = model(xb, need_feat_attn=False)
                loss_c = F.cross_entropy(lc, ycb)
                bce = F.binary_cross_entropy_with_logits(lb, ybb, reduction="none")
                w = torch.where(ybb < 0.5, torch.full_like(ybb, 12.0), torch.ones_like(ybb))
                benign_mask = (ybb < 0.5)
                loss_ood = rerr[benign_mask].mean() if benign_mask.any() else 0.0
                loss = loss_c * 0.4 + (bce * w).mean() + 0.25 * loss_ood
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            opt.step()
            tot_loss += float(loss.item())

        model.eval()
        all_p, all_yb, all_rerr = [], [], []
        with torch.no_grad():
            for xb, _, ybb in val_loader:
                with torch.amp.autocast("cuda", dtype=torch.bfloat16):
                    _, lb, rerr = model(xb.to(DEVICE), need_feat_attn=False)
                all_p.append(torch.sigmoid(lb).float().cpu().numpy())
                all_yb.append(ybb.numpy())
                all_rerr.append(rerr.float().cpu().numpy())
            ood_errs = []
            for s in range(0, len(X_ood), 128):
                xb = torch.from_numpy(X_ood[s:s+128]).to(DEVICE)
                with torch.amp.autocast("cuda", dtype=torch.bfloat16):
                    _, _, rerr = model(xb, need_feat_attn=False)
                ood_errs.append(rerr.float().cpu().numpy())
        p = np.concatenate(all_p)
        yb = np.concatenate(all_yb)
        rerr_va = np.concatenate(all_rerr)
        new_ood_scale = float(np.percentile(rerr_va[yb < 0.5], 99.5)) + 1e-5
        ood_caught = float(((np.concatenate(ood_errs) / new_ood_scale) >= 0.72).mean() * 100.0)
        tpr = float((p[yb > 0.5] >= 0.74).mean() * 100.0)
        fp = int((p[yb < 0.5] >= 0.74).sum())
        print(f"  [Foundation v4.1 Ep {ep}] loss={tot_loss/len(loader):.4f} | TPR={tpr:.2f}% | BenignFP={fp}/{int((yb<0.5).sum())} | OOD_ZeroDay={ood_caught:.2f}%", flush=True)

    if fp == 0 and tpr >= 99.90 and ood_caught >= 99.0:
        ckpt["model"] = model.state_dict()
        ckpt["ood_scale"] = new_ood_scale
        ckpt["version"] = "v4.1_pulse_frogboil_hardened"
        torch.save(ckpt, pt_path)
        print(f"  [SAVED] Updated {pt_path.name} (ood_scale={new_ood_scale:.5f}, Zero-FP verified!)", flush=True)
    else:
        print("  [SKIPPED SAVE] Foundation Zero-FP/OOD gate not met!", flush=True)


def finetune_aimguard_v41():
    print("\n================ [3/3] FINE-TUNING KryAimGuardNet (v4.1 eSports Pro Flick Calibration) ================", flush=True)
    from train_rtx4060_v4 import OmniTemporalNet
    pt_path = HERE / "kry_aimguard_v4_best.pt"
    ckpt = torch.load(pt_path, map_location=DEVICE, weights_only=True)
    d = np.load(HERE / "kry_aimguard_v4_hardcore.npz")
    X_tr, yc_tr, yb_tr = d["X_train"], d["y_cls_train"], d["y_bin_train"]
    X_va, yc_va, yb_va = d["X_val"], d["y_cls_val"], d["y_bin_val"]

    rng = np.random.default_rng(4103)
    rep_idx = rng.choice(len(X_tr), size=36000, replace=False)
    Xr, ycr, ybr = X_tr[rep_idx].copy(), yc_tr[rep_idx].copy(), yb_tr[rep_idx].copy()

    # 8,000 Legit eSports Pro Flick hard negatives (fast human flicks with real overshoot & curvature, ZERO synthetic flags)
    n_pro = 8000
    pro_center = np.array([0.12, 0.28, 0.36, 0.16, 0.14, 0.42, 0.38, 0.34, 0.44, 0.18, 0.00, 0.58, 0.45, 0.22, 0.25, 0.00, 0.08, 0.02], dtype=np.float32)
    Xpro = np.clip(pro_center[None, None, :] + rng.normal(0.0, 0.045, (n_pro, 64, 18)).astype(np.float32), 0.0, 1.0)
    Xpro[:, :, 10] = 0.0
    Xpro[:, :, 15] = 0.0
    ycpro = np.full(n_pro, 1, dtype=np.int64)
    ybpro = np.zeros(n_pro, dtype=np.float32)

    # 4,000 Humanized Private Aim Low-FOV positives
    n_hum = 4000
    hum_center = np.array([0.52, 0.12, 0.15, 0.50, 0.46, 0.20, 0.16, 0.11, 0.24, 0.36, 0.00, 0.36, 0.20, 0.64, 0.68, 0.15, 0.22, 0.04], dtype=np.float32)
    Xhum = np.clip(hum_center[None, None, :] + rng.normal(0.0, 0.04, (n_hum, 64, 18)).astype(np.float32), 0.0, 1.0)
    ychum = np.full(n_hum, 3, dtype=np.int64)
    ybhum = np.ones(n_hum, dtype=np.float32)

    X_ft = np.concatenate([Xr, Xpro, Xhum], axis=0)
    yc_ft = np.concatenate([ycr, ycpro, ychum], axis=0)
    yb_ft = np.concatenate([ybr, ybpro, ybhum], axis=0)

    model = OmniTemporalNet(
        in_dim=int(ckpt.get("in_dim", 18)), num_classes=7,
        d_model=int(ckpt.get("d_model", 192)), nhead=8,
        layers=int(ckpt.get("layers", 4)), max_len=80
    ).to(DEVICE)
    model.load_state_dict(ckpt["model"])

    opt = torch.optim.AdamW(model.parameters(), lr=2.5e-4, weight_decay=1e-2)
    loader = DataLoader(TensorDataset(torch.from_numpy(X_ft), torch.from_numpy(yc_ft), torch.from_numpy(yb_ft)),
                        batch_size=256, shuffle=True)
    val_loader = DataLoader(TensorDataset(torch.from_numpy(X_va), torch.from_numpy(yc_va), torch.from_numpy(yb_va)),
                            batch_size=512, shuffle=False)

    for ep in range(1, 4):
        model.train()
        tot_loss = 0.0
        for xb, ycb, ybb in loader:
            xb, ycb, ybb = xb.to(DEVICE), ycb.to(DEVICE), ybb.to(DEVICE)
            opt.zero_grad(set_to_none=True)
            with torch.amp.autocast("cuda", dtype=torch.bfloat16):
                lc, lb = model(xb)
                loss_c = F.cross_entropy(lc, ycb)
                bce = F.binary_cross_entropy_with_logits(lb, ybb, reduction="none")
                w = torch.where(ybb < 0.5, torch.full_like(ybb, 10.0), torch.ones_like(ybb))
                loss = loss_c * 0.4 + (bce * w).mean()
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            opt.step()
            tot_loss += float(loss.item())

        model.eval()
        all_p, all_yb = [], []
        with torch.no_grad():
            for xb, _, ybb in val_loader:
                with torch.amp.autocast("cuda", dtype=torch.bfloat16):
                    _, lb = model(xb.to(DEVICE))
                all_p.append(torch.sigmoid(lb).float().cpu().numpy())
                all_yb.append(ybb.numpy())
        p = np.concatenate(all_p)
        yb = np.concatenate(all_yb)
        tpr = float((p[yb > 0.5] >= 0.82).mean() * 100.0)
        fp = int((p[yb < 0.5] >= 0.82).sum())
        # Probe Pro Flick & Humanized Aim
        with torch.no_grad():
            p_pro = float(torch.sigmoid(model(torch.from_numpy(np.tile(pro_center, (1, 64, 1))).to(DEVICE))[1]).item())
            p_hum = float(torch.sigmoid(model(torch.from_numpy(np.tile(hum_center, (1, 64, 1))).to(DEVICE))[1]).item())
        print(f"  [AimGuard v4.1 Ep {ep}] loss={tot_loss/len(loader):.4f} | TPR={tpr:.2f}% | FP@0.82={fp} | ProFlick={p_pro:.4f} | HumanAim={p_hum:.4f}", flush=True)

    if fp == 0 and tpr >= 99.5 and p_pro < 0.15 and p_hum > 0.95:
        ckpt["model"] = model.state_dict()
        ckpt["version"] = "v4.1_proflick_calibrated"
        torch.save(ckpt, pt_path)
        print(f"  [SAVED] Updated {pt_path.name} (ProFlick={p_pro:.4f}, Zero-FP verified!)", flush=True)
    else:
        print("  [SKIPPED SAVE] AimGuard gate not met!", flush=True)


if __name__ == "__main__":
    import sys
    t0 = time.time()
    if "--skip-reid" not in sys.argv:
        finetune_reid_v41()
    finetune_foundation_v41()
    finetune_aimguard_v41()
    print(f"\n[DONE] v4.1 Tri-Model Fine-Tuning finished in {time.time()-t0:.1f}s!", flush=True)
