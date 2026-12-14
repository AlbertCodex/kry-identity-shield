"""
KRY Anti-Spoofing 10.0 - KryEntangledNet (~8.1M Params) RTX 4060 Trainer
========================================================================
CLIP-Style Bidirectional Cross-Attention Hardware-Human Entanglement Network!
Projects BOTH:
  - x_hw  (32-d): Machine & Physical Environment (VBlank Hz, GPU/CPU/DRAM/NVMe, HID Polling, Ergonomics, DPI, Audio, Bus)
  - x_hum (64-d): Human Behavioral DNA (Pointer kinematics, Jerk, Keystroke rhythm, Scroll, Circadian, Ergonomics, Tremor)
into a SHARED 128-d Cross-Modal Latent Space + 4-Layer Bidirectional Cross-Attention Fusion.

Detects:
  0: GENUINE_COUPLED           (real human physically coupled to their live KRYM hardware - including pro players & GPU upgrades!)
  1: REPLAY_STOLEN_KRYH        (stolen/replayed behav64 injected onto a different PC's VBlank/HID/Ergonomics!)
  2: HID_VBLANK_PHASE_DESYNC   (kinematic polling quantization / frame-paced reaction contradicts live monitor & USB polling!)
  3: SYNTHETIC_BOT_MISMATCH    (scripted/DMA/AI-YOLO bot output decoupled from physiological human-hardware loop!)
"""

import argparse
import time
from pathlib import Path

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

ROOT = Path(__file__).resolve().parent
WEIGHTS_DIR = ROOT / "weights"
WEIGHTS_DIR.mkdir(parents=True, exist_ok=True)

ENTANGLE_CLASSES = [
    "GENUINE_COUPLED",
    "REPLAY_STOLEN_KRYH",
    "HID_VBLANK_PHASE_DESYNC",
    "SYNTHETIC_BOT_MISMATCH",
]


class CrossAttnBlock(nn.Module):
    def __init__(self, d_model: int, nhead: int = 8, dropout: float = 0.08):
        super().__init__()
        self.norm_q = nn.LayerNorm(d_model)
        self.norm_kv = nn.LayerNorm(d_model)
        self.attn = nn.MultiheadAttention(d_model, nhead, dropout=dropout, batch_first=True)
        self.norm_ff = nn.LayerNorm(d_model)
        self.ff = nn.Sequential(
            nn.Linear(d_model, d_model * 4),
            nn.GELU(),
            nn.Dropout(dropout),
            nn.Linear(d_model * 4, d_model),
        )

    def forward(self, q: torch.Tensor, kv: torch.Tensor) -> torch.Tensor:
        qn = self.norm_q(q)
        kvn = self.norm_kv(kv)
        out, _ = self.attn(qn, kvn, kvn, need_weights=False)
        x = q + out
        x = x + self.ff(self.norm_ff(x))
        return x


class KryEntangledNet(nn.Module):
    """
    ~8.1M-parameter CLIP-Style Bidirectional Cross-Attention Entanglement Network.
    HW Tokens (4 x 8-d = 32-d) <-> Human Tokens (8 x 8-d = 64-d).
    """

    def __init__(self, d_model: int = 256, nhead: int = 8, depth: int = 4, latent_dim: int = 128):
        super().__init__()
        self.d_model = d_model
        self.hw_projs = nn.ModuleList([
            nn.Sequential(nn.Linear(8, d_model), nn.LayerNorm(d_model), nn.GELU(), nn.Linear(d_model, d_model))
            for _ in range(4)
        ])
        self.hum_projs = nn.ModuleList([
            nn.Sequential(nn.Linear(8, d_model), nn.LayerNorm(d_model), nn.GELU(), nn.Linear(d_model, d_model))
            for _ in range(8)
        ])
        self.hw_pos = nn.Parameter(torch.randn(1, 4, d_model) * 0.02)
        self.hum_pos = nn.Parameter(torch.randn(1, 8, d_model) * 0.02)

        self.hw_to_hum = nn.ModuleList([CrossAttnBlock(d_model, nhead) for _ in range(depth)])
        self.hum_to_hw = nn.ModuleList([CrossAttnBlock(d_model, nhead) for _ in range(depth)])

        self.proj_hw = nn.Sequential(nn.LayerNorm(d_model), nn.Linear(d_model, latent_dim))
        self.proj_hum = nn.Sequential(nn.LayerNorm(d_model), nn.Linear(d_model, latent_dim))

        # Joint Energy & Classification Head: [z_hw_pool, z_hum_pool, |diff|, prod]
        self.cls_head = nn.Sequential(
            nn.LayerNorm(d_model * 4),
            nn.Linear(d_model * 4, d_model * 2),
            nn.GELU(),
            nn.Dropout(0.10),
            nn.Linear(d_model * 2, len(ENTANGLE_CLASSES)),
        )
        self.forge_head = nn.Sequential(
            nn.LayerNorm(d_model * 4),
            nn.Linear(d_model * 4, d_model),
            nn.GELU(),
            nn.Linear(d_model, 1),
        )

    def forward(self, x_hw: torch.Tensor, x_hum: torch.Tensor):
        # x_hw: [B, 32], x_hum: [B, 64]
        hw_t = torch.stack([p(x_hw[:, i * 8:(i + 1) * 8]) for i, p in enumerate(self.hw_projs)], dim=1) + self.hw_pos
        hum_t = torch.stack([p(x_hum[:, i * 8:(i + 1) * 8]) for i, p in enumerate(self.hum_projs)], dim=1) + self.hum_pos

        for b_h2u, b_u2h in zip(self.hw_to_hum, self.hum_to_hw):
            hw_next = b_h2u(hw_t, hum_t)
            hum_next = b_u2h(hum_t, hw_t)
            hw_t, hum_t = hw_next, hum_next

        hw_p = hw_t.mean(dim=1)
        hum_p = hum_t.mean(dim=1)
        z_hw = F.normalize(self.proj_hw(hw_p), p=2, dim=-1)
        z_hum = F.normalize(self.proj_hum(hum_p), p=2, dim=-1)
        ent_cos = (z_hw * z_hum).sum(dim=-1)

        fused = torch.cat([hw_p, hum_p, torch.abs(hw_p - hum_p), hw_p * hum_p], dim=-1)
        cls_logits = self.cls_head(fused)
        forge_logit = self.forge_head(fused).squeeze(-1)
        return cls_logits, forge_logit, ent_cos, z_hw, z_hum


def sample_coupled_batch(batch_size: int, rng: np.random.Generator):
    """
    Synthesizes physically coupled (KRYM 32-d, KRYH 64-d) pairs and 3 forgery classes.
    Physical coupling laws learned by the network:
      - x_hw[0..9]  <-> x_hum[46..55]: live OS ergonomics, DPI, aspect, monitor Hz, mouse speed/accel, kbd layouts MUST align!
      - x_hw[10]    (HID polling tier) & x_hw[11] (VBlank Hz) <-> x_hum[0..5] (velocity ceiling / polling quantization)
      - x_hw[12]    (tremor/HID crystal coherence) <-> x_hum[58..59] (8-12Hz physiological tremor & timing entropy)
      - x_hw[13..31]: silicon physics (DRAM/NVMe/PUF/PCIe/ACPI/Bus/Net) -> varies freely across legit GPU/SSD upgrades!
    """
    n_gen = batch_size // 2
    n_f1 = batch_size // 6
    n_f2 = batch_size // 6
    n_f3 = batch_size - n_gen - n_f1 - n_f2

    def make_genuine(n: int):
        hw = rng.uniform(0.10, 0.90, size=(n, 32)).astype(np.float32)
        hum = rng.uniform(0.12, 0.88, size=(n, 64)).astype(np.float32)
        # Strict physical alignment between live KRYM ergonomics/display/HID [0..9] and KRYH [46..55]
        hum[:, 46:56] = np.clip(hw[:, 0:10] + rng.normal(0.0, 0.022, size=(n, 10)).astype(np.float32), 0.0, 1.0)
        # HID polling & VBlank coherence with kinematic smoothness / micro-tremor
        hw[:, 10] = rng.uniform(0.15, 0.95, size=n)  # polling tier
        hw[:, 11] = hum[:, 53]                       # VBlank Hz matches display refresh
        hw[:, 12] = np.clip(hum[:, 58] + rng.normal(0.0, 0.04, size=n), 0.0, 1.0)
        hw[:, 13] = rng.uniform(0.0, 0.05, size=n)   # hidDualInject = 0
        hum[:, 56] = rng.uniform(0.25, 0.96, size=n) # maturity (includes clean learners!)
        hum[:, 58] = rng.uniform(0.55, 0.94, size=n) # physiological 8-12Hz tremor
        hum[:, 59] = rng.uniform(0.55, 0.94, size=n) # natural timing entropy
        hw[:, 12] = np.clip(hum[:, 58] + rng.normal(0.0, 0.04, size=n), 0.0, 1.0)
        return hw, hum

    # Class 0: Genuine physically coupled (including legit GPU/SSD swaps & pro players!)
    hw0, hum0 = make_genuine(n_gen)
    y0 = np.zeros(n_gen, dtype=np.int64)

    # Class 1: Stolen/Replayed KRYH injected onto a DIFFERENT KRYM PC (ergonomics/display/HID mismatch!)
    hw1, _ = make_genuine(n_f1)
    _, hum1 = make_genuine(n_f1)
    # Guarantee meaningful separation on at least 5 coupled ergonomics/display axes
    hum1[:, 46:56] = np.clip(1.0 - hw1[:, 0:10] + rng.normal(0.0, 0.08, size=(n_f1, 10)).astype(np.float32), 0.05, 0.95)
    y1 = np.ones(n_f1, dtype=np.int64)

    # Class 2: HID/VBlank Phase Desync (spoofed/injected kinematics vs real monitor/USB polling/tremor)
    hw2, hum2 = make_genuine(n_f2)
    hw2[:, 11] = np.clip(1.0 - hum2[:, 53], 0.05, 0.95)  # VBlank Hz split
    hw2[:, 12] = rng.uniform(0.02, 0.18, size=n_f2)       # Measured HID tremor contradicts claimed human tremor!
    hw2[:, 13] = rng.uniform(0.75, 1.00, size=n_f2)       # Dual HID injection / phase split
    y2 = np.full(n_f2, 2, dtype=np.int64)

    # Class 3: Synthetic Bot / Triggerbot Decoupled from Human-Hardware Loop
    hw3, hum3 = make_genuine(n_f3)
    hum3[:, 4] = rng.uniform(0.93, 1.00, size=n_f3)
    hum3[:, 6] = rng.uniform(0.00, 0.05, size=n_f3)
    hum3[:, 58] = rng.uniform(0.00, 0.14, size=n_f3)
    hum3[:, 59] = rng.uniform(0.02, 0.16, size=n_f3)
    hw3[:, 12] = rng.uniform(0.00, 0.12, size=n_f3)
    y3 = np.full(n_f3, 3, dtype=np.int64)

    x_hw = np.concatenate([hw0, hw1, hw2, hw3], axis=0)
    x_hum = np.concatenate([hum0, hum1, hum2, hum3], axis=0)
    y_cls = np.concatenate([y0, y1, y2, y3], axis=0)
    y_bin = (y_cls > 0).astype(np.float32)
    return x_hw, x_hum, y_cls, y_bin


def audit_entangled(model: KryEntangledNet, device: torch.device) -> dict:
    model.eval()
    rng = np.random.default_rng(202610)
    x_hw, x_hum, y_cls, y_bin = sample_coupled_batch(1200, rng)
    with torch.no_grad():
        lc, lb, ecos, _, _ = model(torch.from_numpy(x_hw).to(device), torch.from_numpy(x_hum).to(device))
        probs = torch.sigmoid(lb).cpu().numpy()
        preds = lc.argmax(-1).cpu().numpy()
        ecos_np = ecos.cpu().numpy()

    gen_mask = (y_cls == 0)
    f1_mask = (y_cls == 1)
    f2_mask = (y_cls == 2)
    f3_mask = (y_cls == 3)
    return {
        "cls_acc": float((preds == y_cls).mean() * 100.0),
        "genuine_fp": int((probs[gen_mask] >= 0.75).sum()),
        "genuine_n": int(gen_mask.sum()),
        "replay_tpr": float((probs[f1_mask] >= 0.75).mean() * 100.0),
        "desync_tpr": float((probs[f2_mask] >= 0.75).mean() * 100.0),
        "bot_tpr": float((probs[f3_mask] >= 0.75).mean() * 100.0),
        "gen_cos": float(np.median(ecos_np[gen_mask])),
        "forge_cos": float(np.median(ecos_np[~gen_mask])),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--epochs", type=int, default=30)
    ap.add_argument("--steps-per-epoch", type=int, default=100)
    args = ap.parse_args()

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    amp_dtype = torch.bfloat16 if (device.type == "cuda" and torch.cuda.is_bf16_supported()) else torch.float32
    print(f"[TRAIN-V10] Device={device} | AMP={amp_dtype} | Epochs={args.epochs}", flush=True)

    model = KryEntangledNet(d_model=256, nhead=8, depth=4, latent_dim=128).to(device)
    n_params = sum(p.numel() for p in model.parameters())
    print(f"[MODEL-V10] KryEntangledNet params={n_params:,} (CLIP Cross-Attn 32-d HW <-> 64-d Human)", flush=True)

    opt = torch.optim.AdamW(model.parameters(), lr=5e-4, weight_decay=2e-4)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=args.epochs, eta_min=1e-5)
    rng = np.random.default_rng(10102026)

    out_path = WEIGHTS_DIR / "kry_entangled_v10_best.pt"
    best_score = -1e9
    t0 = time.time()

    for ep in range(1, args.epochs + 1):
        model.train()
        tot_loss = 0.0
        for _ in range(args.steps_per_epoch):
            x_hw, x_hum, y_cls, y_bin = sample_coupled_batch(240, rng)
            t_hw = torch.from_numpy(x_hw).to(device)
            t_hum = torch.from_numpy(x_hum).to(device)
            t_cls = torch.from_numpy(y_cls).to(device)
            t_bin = torch.from_numpy(y_bin).to(device)

            opt.zero_grad(set_to_none=True)
            with torch.amp.autocast(device_type=device.type, dtype=amp_dtype, enabled=(device.type == "cuda")):
                lc, lb, ecos, _, _ = model(t_hw, t_hum)
                loss_cls = F.cross_entropy(lc, t_cls)
                loss_bin = F.binary_cross_entropy_with_logits(lb, t_bin)
                # CLIP-style cosine alignment loss: push genuine pairs to +0.92, forged pairs to -0.50!
                target_cos = torch.where(t_bin < 0.5, torch.full_like(ecos, 0.92), torch.full_like(ecos, -0.50))
                loss_clip = F.smooth_l1_loss(ecos, target_cos) * 1.2
                loss = loss_cls + loss_bin + loss_clip

            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 2.0)
            opt.step()
            tot_loss += float(loss.item())

        sched.step()
        if ep == 1 or ep % 5 == 0 or ep == args.epochs:
            m = audit_entangled(model, device)
            score = m["cls_acc"] + m["replay_tpr"] + m["desync_tpr"] + m["bot_tpr"] - 30.0 * m["genuine_fp"]
            print(
                f"[Ep {ep:02d}/{args.epochs} | {time.time()-t0:5.1f}s] loss={tot_loss/args.steps_per_epoch:.4f} | "
                f"ClsAcc={m['cls_acc']:.2f}% | GenFP={m['genuine_fp']}/{m['genuine_n']} | "
                f"ReplayTPR={m['replay_tpr']:.2f}% | DesyncTPR={m['desync_tpr']:.2f}% | BotTPR={m['bot_tpr']:.2f}% | "
                f"CLIP_Cos(gen={m['gen_cos']:.3f},forge={m['forge_cos']:.3f})",
                flush=True,
            )
            if score > best_score:
                best_score = score
                torch.save({
                    "model_state": model.state_dict(),
                    "d_model": 256,
                    "nhead": 8,
                    "depth": 4,
                    "latent_dim": 128,
                    "classes": ENTANGLE_CLASSES,
                    "metrics": m,
                    "params": n_params,
                }, out_path)

    print(f"[SAVED] Best KryEntangledNet -> {out_path}", flush=True)


if __name__ == "__main__":
    main()
