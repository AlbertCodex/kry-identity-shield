"""
KRY Anti-Spoofing 5.5 - Automated Red-vs-Blue Adversarial Self-Play Engine (Front 4, RTX 4060)
----------------------------------------------------------------------------------------------
Red Agent: Evolves 12,000 mutated spoofer evasion vectors trying to fool KryReIdSiamese22M
           (dropping p_same < 0.90 on a genuinely same banned PC without replacing the whole PC!).
Blue Agent: Harvests all Red breakthroughs (real evasion cracks!), mixes with Zero-FP Cybercafe
            Twin & Secondhand 1/2-Part guards (fp_pen=12.0), hardens KryReIdSiamese22M in-place,
            and re-tests Red to verify Evasion Rate Collapse + TwinFP=0 + 2ndHandFP=0!
"""

import time
from pathlib import Path
import numpy as np
import torch
import torch.nn.functional as F
from torch.utils.data import TensorDataset, DataLoader

HERE = Path(__file__).resolve().parent
WEIGHTS = HERE / "weights"
DEVICE = torch.device("cuda" if torch.cuda.is_available() else "cpu")


def generate_red_mutants(n: int = 12000, seed: int = 5501) -> np.ndarray:
    """
    Red Agent generates hard mutated same-PC evasion vectors:
      - ALL 14 software/firmware/network serials [0..13] = 0 (completely spoofed/wiped + fTPM reset + fresh OS!)
      - Red randomly drops/spoofs subsets of GPU/Display/HID/Audio, BUT keeps at least 2 physical
        unspoofable subsystems (e.g. PCIe+ACPI + SMT/CCD + Audio/HID or GPU_Skew + PUF4 + SMT/CCD + DeviceLedger >= 2)!
    """
    rng = np.random.default_rng(seed)
    X = np.zeros((n, 36), dtype=np.float32)
    for i in range(n):
        strat = i % 4
        if strat == 0:
            # Red Mutant A: Spoofed ALL serials + fTPM + OS + dropped PUF4 hash, kept GPU_Skew + PCIe + ACPI + SMT/CCD + Audio/VBlank drift
            X[i, 14] = 1.0; X[i, 15] = 1.0; X[i, 16] = 1.0; X[i, 23] = 1.0; X[i, 25] = 1.0
            X[i, 26:31] = rng.uniform(0.55, 0.95, 5)
            X[i, 31] = rng.uniform(0.65, 1.0)
            X[i, 32] = rng.uniform(0.20, 0.70)
            X[i, 33] = rng.uniform(0.50, 0.98)
            X[i, 34] = rng.uniform(0.40, 0.80); X[i, 35] = rng.uniform(0.45, 0.85)
        elif strat == 1:
            # Red Mutant B: Spoofed ALL serials + thermal-noisy clocks (GPU/Audio/VB drifted 0.35..0.65!) + HID + PCIe + SMT/CCD
            X[i, 15] = 1.0; X[i, 17] = 1.0; X[i, 18] = 1.0; X[i, 23] = 1.0
            X[i, 26:29] = rng.uniform(0.32, 0.65, 3)  # noisy thermal drift!
            X[i, 29:31] = rng.uniform(0.72, 0.96, 2)  # true CPU silicon bounce
            X[i, 31:34] = rng.uniform(0.65, 0.98, 3)
            X[i, 34] = rng.uniform(0.45, 0.80); X[i, 35] = rng.uniform(0.50, 0.85)
        elif strat == 2:
            # Red Mutant C: Swapped GPU + Monitor + RAM upgrade, kept Mobo(PCIe+ACPI) + CPU(uArch+SMT/CCD) + HID + Audio + Ledger
            X[i, 15] = 1.0; X[i, 16] = 1.0; X[i, 17] = 1.0; X[i, 18] = 1.0; X[i, 23] = 1.0
            X[i, 26] = rng.uniform(0.05, 0.25)        # new GPU clock
            X[i, 27] = rng.uniform(0.70, 0.96)        # same Audio DSP crystal
            X[i, 28] = rng.uniform(0.05, 0.25)        # new Monitor VBlank
            X[i, 29:31] = rng.uniform(0.75, 0.97, 2)  # same CPU bounce
            X[i, 31] = rng.uniform(0.70, 0.98)
            X[i, 32] = rng.uniform(0.75, 1.00)
            X[i, 33] = rng.uniform(0.25, 0.60)        # upgraded RAM/Disk!
            X[i, 34] = rng.uniform(0.40, 0.70); X[i, 35] = rng.uniform(0.45, 0.75)
        else:
            # Red Mutant D: Partial USB unplug + fresh OS + fTPM reset + noisy clocks, kept GPU + PCIe + ACPI + PUF4 + SMT/CCD
            X[i, 14] = 1.0; X[i, 15] = 1.0; X[i, 16] = 1.0; X[i, 19] = 1.0; X[i, 23] = 1.0; X[i, 25] = 1.0
            X[i, 26:31] = rng.uniform(0.50, 0.92, 5)
            X[i, 31] = rng.uniform(0.75, 1.0)
            X[i, 32] = rng.uniform(0.15, 0.55)        # unplugged peripherals
            X[i, 33] = rng.uniform(0.55, 0.95)
            X[i, 34] = rng.uniform(0.50, 0.85); X[i, 35] = rng.uniform(0.50, 0.85)
    return X


def eval_red(model, X_red: np.ndarray) -> tuple[float, np.ndarray]:
    model.eval()
    probs = []
    with torch.no_grad():
        for s in range(0, len(X_red), 512):
            xb = torch.from_numpy(X_red[s:s+512]).to(DEVICE)
            with torch.amp.autocast("cuda", dtype=torch.bfloat16):
                _, lb, _, _ = model(xb)
            probs.append(torch.sigmoid(lb).float().cpu().numpy())
    p = np.concatenate(probs)
    evasion_rate = float((p < 0.90).mean() * 100.0)
    return evasion_rate, p


def main():
    from train_rtx4060_v7_reid import KryReIdSiamese22M
    pt_path = WEIGHTS / "kry_rtx4060_v7_reid_22m_best.pt"
    ckpt = torch.load(pt_path, map_location=DEVICE, weights_only=True)
    model = KryReIdSiamese22M(
        num_features=int(ckpt.get("num_features", 36)), num_classes=int(ckpt.get("num_classes", 8)),
        d_model=int(ckpt.get("d_model", 512)), nhead=int(ckpt.get("nhead", 8)),
        dim_ff=int(ckpt.get("dim_ff", 2048)), layers=int(ckpt.get("layers", 6)),
    ).to(DEVICE)
    model.load_state_dict(ckpt["model"])

    t0 = time.time()
    X_red_train = generate_red_mutants(12000, seed=5501)
    X_red_test  = generate_red_mutants(4000, seed=5599)

    ev_before, p_before = eval_red(model, X_red_test)
    cracks_idx = np.where(eval_red(model, X_red_train)[1] < 0.90)[0]
    print(f"[SELF-PLAY] BEFORE Blue Hardening: Red Held-Out Evasion Rate = {ev_before:.2f}% | Harvested Cracks = {len(cracks_idx)}/12000", flush=True)

    # Zero-FP validation & replay from main KRY dataset if available
    npz_path = Path(__file__).resolve().parent / "datasets" / "kry_reid_v7_22m.npz"
    d = np.load(npz_path)
    X_va, yc_va, yb_va = d["X_val"], d["y_cls_val"], d["y_bin_val"]
    rng = np.random.default_rng(5502)
    rep = rng.choice(len(d["X_train"]), size=28000, replace=False)

    # Mix Replay + ALL Red Mutants (heavily weighting cracks!)
    X_cracks = X_red_train[cracks_idx] if len(cracks_idx) > 0 else X_red_train[:2000]
    X_blue = np.concatenate([d["X_train"][rep], X_red_train, np.repeat(X_cracks, 3, axis=0)], axis=0)
    yc_blue = np.concatenate([d["y_cls_train"][rep], np.full(len(X_red_train) + 3 * len(X_cracks), 6, dtype=np.int64)], axis=0)
    yb_blue = np.concatenate([d["y_bin_train"][rep], np.ones(len(X_red_train) + 3 * len(X_cracks), dtype=np.float32)], axis=0)

    opt = torch.optim.AdamW(model.parameters(), lr=9e-5, weight_decay=1e-2)
    ld = DataLoader(TensorDataset(torch.from_numpy(X_blue), torch.from_numpy(yc_blue), torch.from_numpy(yb_blue)), batch_size=256, shuffle=True)
    for ep in range(1, 3):
        model.train()
        for xb, ycb, ybb in ld:
            xb, ycb, ybb = xb.to(DEVICE), ycb.to(DEVICE), ybb.to(DEVICE)
            opt.zero_grad(set_to_none=True)
            with torch.amp.autocast("cuda", dtype=torch.bfloat16):
                lc, lb, _, _ = model(xb)
                bce = F.binary_cross_entropy_with_logits(lb, ybb, reduction="none")
                w = torch.where(ybb < 0.5, torch.full_like(ybb, 14.0), torch.ones_like(ybb))
                loss = F.cross_entropy(lc, ycb) * 0.35 + (bce * w).mean()
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            opt.step()

    ev_after, _ = eval_red(model, X_red_test)
    # Full 27,000-pair Zero-FP gate check!
    model.eval()
    va_p = []
    with torch.no_grad():
        for s in range(0, len(X_va), 512):
            with torch.amp.autocast("cuda", dtype=torch.bfloat16):
                _, lb, _, _ = model(torch.from_numpy(X_va[s:s+512]).to(DEVICE))
            va_p.append(torch.sigmoid(lb).float().cpu().numpy())
    vp = np.concatenate(va_p)
    twin_fp = int((vp[yc_va == 1] >= 0.90).sum())
    sh_fp = int((vp[yc_va == 2] >= 0.90).sum())
    any_fp = int((vp[yb_va < 0.5] >= 0.90).sum())
    tpr = float((vp[yb_va > 0.5] >= 0.90).mean() * 100.0)
    print(f"[SELF-PLAY] AFTER  Blue Hardening ({time.time()-t0:.1f}s): Red Held-Out Evasion Rate = {ev_after:.2f}% | Val TPR={tpr:.2f}% | FP={any_fp} (TwinFP={twin_fp}, 2ndHandFP={sh_fp})", flush=True)

    if any_fp == 0 and twin_fp == 0 and sh_fp == 0 and tpr >= 99.90 and ev_after <= ev_before:
        ckpt["model"] = model.state_dict()
        ckpt["version"] = "v5.5_selfplay_hardened"
        torch.save(ckpt, pt_path)
        print(f"[SELF-PLAY] [SAVED] Hardened {pt_path.name} (Zero-FP verified!)", flush=True)
    else:
        print("[SELF-PLAY] [SKIPPED SAVE] Gate not met.", flush=True)


if __name__ == "__main__":
    main()
