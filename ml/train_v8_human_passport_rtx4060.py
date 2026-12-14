"""
KRY Anti-Spoofing 8.0 — KryHumanPassportNet (Metric Learning 64-d -> 128-d) RTX 4060 Trainer
=============================================================================================
Trains a ~6.8M-parameter Modality-Aware Transformer Encoder with Sub-Center ArcFace +
Supervised Contrastive (SupCon) Loss + Hard-Negative Sibling/Same-PC Mining + Bot-Kinematics Head.

Zero-PII by design: learns ONLY biomechanical timing, wrist jerk, keystroke rollover/dwell,
circadian rhythm, and ergonomic habit embeddings on the 128-d unit hypersphere (256 bytes FP16).

Verification Gates (printed at completion):
  - SameHuman_NewPC_TPR    @ cos>=0.78 (same human buys brand-new PC + new mouse/ergonomics!)
  - SameHuman_Tired_TPR    @ cos>=0.78 (fatigue / time-of-day drift)
  - Brothers_SamePC_FP     @ cos>=0.78 (HARD NEGATIVE: 2 siblings sharing 1 PC, same DPI/screen/TZ!)
  - DiffHuman_Random_FP    @ cos>=0.78
  - Bot_Synthetic_TPR / CleanHuman_BotFP
"""

import argparse
import math
import time
from pathlib import Path

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

ROOT = Path(__file__).resolve().parent
WEIGHTS_DIR = ROOT / "weights"
WEIGHTS_DIR.mkdir(parents=True, exist_ok=True)


class KryHumanPassportNet(nn.Module):
    """
    Modality-Aware Transformer Encoder (64-d Behavioral DNA -> 128-d Unit-Sphere Human Embedding)
    + Auxiliary Synthetic/Bot Kinematics Classifier Head.
    6 semantic modality tokens:
      0: Pointer Micro-Kinematics (dims  0..15, 16-d)
      1: Keystroke Rhythm         (dims 16..29, 14-d)
      2: Scroll & Focus Cadence   (dims 30..37,  8-d)
      3: Circadian & Session      (dims 38..45,  8-d)
      4: Ergonomics & Workspace   (dims 46..55, 10-d)
      5: Maturity & Naturalness   (dims 56..63,  8-d)
    """

    SLICES = [(0, 16), (16, 30), (30, 38), (38, 46), (46, 56), (56, 64)]

    def __init__(self, d_model: int = 256, nhead: int = 8, num_layers: int = 6, emb_dim: int = 128):
        super().__init__()
        self.d_model = d_model
        self.emb_dim = emb_dim
        self.mod_projs = nn.ModuleList([
            nn.Sequential(
                nn.Linear(hi - lo, d_model),
                nn.LayerNorm(d_model),
                nn.GELU(),
                nn.Linear(d_model, d_model),
            )
            for lo, hi in self.SLICES
        ])
        self.full_proj = nn.Sequential(
            nn.Linear(64, d_model),
            nn.LayerNorm(d_model),
            nn.GELU(),
            nn.Linear(d_model, d_model),
        )
        self.mod_pos = nn.Parameter(torch.randn(1, 7, d_model) * 0.02)
        enc_layer = nn.TransformerEncoderLayer(
            d_model=d_model,
            nhead=nhead,
            dim_feedforward=d_model * 4,
            dropout=0.08,
            activation="gelu",
            batch_first=True,
            norm_first=True,
        )
        self.encoder = nn.TransformerEncoder(enc_layer, num_layers=num_layers, enable_nested_tensor=False)
        self.pool_attn = nn.Linear(d_model, 1)
        self.emb_head = nn.Sequential(
            nn.LayerNorm(d_model * 2),
            nn.Linear(d_model * 2, d_model),
            nn.GELU(),
            nn.LayerNorm(d_model),
            nn.Linear(d_model, emb_dim),
        )
        self.bot_head = nn.Sequential(
            nn.LayerNorm(d_model * 2),
            nn.Linear(d_model * 2, 128),
            nn.GELU(),
            nn.Linear(128, 1),
        )

    def forward(self, x: torch.Tensor):
        # x: [B, 64]
        toks = [proj(x[:, lo:hi]) for proj, (lo, hi) in zip(self.mod_projs, self.SLICES)]
        toks.append(self.full_proj(x))
        h = torch.stack(toks, dim=1) + self.mod_pos  # [B, 7, D]
        h = self.encoder(h)
        w = torch.softmax(self.pool_attn(h), dim=1)  # [B, 7, 1]
        pooled = (h * w).sum(dim=1)
        fused = torch.cat([pooled, h[:, -1, :]], dim=-1)  # [B, 2D]
        emb = F.normalize(self.emb_head(fused), p=2, dim=-1)
        bot_logit = self.bot_head(fused).squeeze(-1)
        return emb, bot_logit


class ArcFaceHead(nn.Module):
    def __init__(self, emb_dim: int, num_classes: int, s: float = 28.0, m: float = 0.35):
        super().__init__()
        self.weight = nn.Parameter(torch.empty(num_classes, emb_dim))
        nn.init.xavier_uniform_(self.weight)
        self.s = s
        self.m = m
        self.cos_m = math.cos(m)
        self.sin_m = math.sin(m)
        self.th = math.cos(math.pi - m)
        self.mm = math.sin(math.pi - m) * m

    def forward(self, emb: torch.Tensor, labels: torch.Tensor) -> torch.Tensor:
        w = F.normalize(self.weight, p=2, dim=-1)
        cosine = F.linear(emb, w).clamp(-1.0 + 1e-6, 1.0 - 1e-6)
        sine = torch.sqrt((1.0 - cosine * cosine).clamp(min=1e-6))
        phi = cosine * self.cos_m - sine * self.sin_m
        phi = torch.where(cosine > self.th, phi, cosine - self.mm)
        one_hot = torch.zeros_like(cosine)
        one_hot.scatter_(1, labels.view(-1, 1), 1.0)
        logits = (one_hot * phi + (1.0 - one_hot) * cosine) * self.s
        return F.cross_entropy(logits, labels)


def generate_human_prototypes(n_humans: int, rng: np.random.Generator) -> np.ndarray:
    """
    Creates realistic distinct human behavioral prototypes across 64 dimensions.
    Dims 0..37 are deep motor/neurological biomechanics (HIGH cross-PC invariance!).
    Dims 38..45 are circadian habits (moderate invariance).
    Dims 46..55 are PC ergonomics (can change completely when human buys a new PC!).
    Dims 56..63 are maturity & naturalness (physiological micro-tremor, entropy).
    """
    protos = rng.uniform(0.12, 0.88, size=(n_humans, 64)).astype(np.float32)
    # Realistic physiological micro-tremor & naturalness for clean humans (dims 56..63)
    protos[:, 56] = rng.uniform(0.72, 0.96, size=n_humans)  # maturity
    protos[:, 57] = rng.uniform(0.70, 0.95, size=n_humans)  # session consistency
    protos[:, 58] = rng.uniform(0.55, 0.92, size=n_humans)  # physiological 8-12Hz micro-tremor
    protos[:, 59] = rng.uniform(0.55, 0.94, size=n_humans)  # timing entropy
    return protos


def sample_human_session(protos: np.ndarray, ids: np.ndarray, rng: np.random.Generator,
                         mode: str = "normal") -> np.ndarray:
    x = protos[ids].copy()
    n = len(ids)
    if mode == "normal":
        # Small natural intra-human session noise
        x[:, :38] += rng.normal(0.0, 0.032, size=(n, 38)).astype(np.float32)
        x[:, 38:46] += rng.normal(0.0, 0.06, size=(n, 8)).astype(np.float32)
        x[:, 46:56] += rng.normal(0.0, 0.025, size=(n, 10)).astype(np.float32)
        x[:, 56:] += rng.normal(0.0, 0.03, size=(n, 8)).astype(np.float32)
    elif mode == "new_pc":
        # Human bought a brand-new PC + new monitor + different DPI/sensitivity/timezone!
        # Ergonomics (46..55) completely randomized; motor biomechanics (0..37) stay true with slight adaptation drift!
        x[:, :38] += rng.normal(0.0, 0.048, size=(n, 38)).astype(np.float32)
        x[:, 38:46] += rng.normal(0.0, 0.09, size=(n, 8)).astype(np.float32)
        x[:, 46:56] = rng.uniform(0.10, 0.90, size=(n, 10)).astype(np.float32)
        x[:, 56:] += rng.normal(0.0, 0.04, size=(n, 8)).astype(np.float32)
    elif mode == "tired":
        # Fatigue / stress / late-night shift: slower speed, slightly higher variance, shifted circadian hour
        x[:, :38] += rng.normal(0.0, 0.052, size=(n, 38)).astype(np.float32)
        x[:, 38:42] = rng.uniform(0.05, 0.95, size=(n, 4)).astype(np.float32)
        x[:, 46:56] += rng.normal(0.0, 0.02, size=(n, 10)).astype(np.float32)
        x[:, 56:] += rng.normal(0.0, 0.04, size=(n, 8)).astype(np.float32)
    elif mode == "bot":
        # Synthetic macro / scripted farm operator: unnaturally straight lines, near-zero micro-tremor & low timing entropy!
        x[:, 4] = rng.uniform(0.92, 1.00, size=n)   # straightness near 1.0
        x[:, 6] = rng.uniform(0.00, 0.06, size=n)   # zero overshoot
        x[:, 16] = rng.uniform(0.02, 0.14, size=n)  # robotic key dwell variance
        x[:, 22] = rng.uniform(0.00, 0.05, size=n)  # robotic rollover
        x[:, 58] = rng.uniform(0.00, 0.12, size=n)  # ZERO physiological 8-12Hz micro-tremor
        x[:, 59] = rng.uniform(0.02, 0.18, size=n)  # low timing entropy
        x[:, 56] = rng.uniform(0.80, 0.98, size=n)
    return np.clip(x, 0.0, 1.0)


def supcon_loss(emb: torch.Tensor, labels: torch.Tensor, temp: float = 0.09) -> torch.Tensor:
    sim = torch.matmul(emb, emb.T) / temp
    mask = torch.eq(labels.unsqueeze(1), labels.unsqueeze(0)).float()
    logits_mask = 1.0 - torch.eye(emb.size(0), device=emb.device)
    mask = mask * logits_mask
    sim = sim - sim.max(dim=1, keepdim=True).values.detach()
    exp_sim = torch.exp(sim) * logits_mask
    log_prob = sim - torch.log(exp_sim.sum(dim=1, keepdim=True) + 1e-6)
    pos_cnt = mask.sum(dim=1).clamp(min=1.0)
    mean_log_pos = (mask * log_prob).sum(dim=1) / pos_cnt
    return -mean_log_pos.mean()


def audit_model(model: KryHumanPassportNet, device: torch.device, seed: int = 999) -> dict:
    model.eval()
    rng = np.random.default_rng(seed)
    n_test = 600
    protos = generate_human_prototypes(n_test, rng)
    ids = np.arange(n_test)

    with torch.no_grad():
        x_base = torch.from_numpy(sample_human_session(protos, ids, rng, "normal")).to(device)
        x_newpc = torch.from_numpy(sample_human_session(protos, ids, rng, "new_pc")).to(device)
        x_tired = torch.from_numpy(sample_human_session(protos, ids, rng, "tired")).to(device)
        x_bot = torch.from_numpy(sample_human_session(protos, ids, rng, "bot")).to(device)

        # HARD NEGATIVE: Brother sharing the EXACT SAME PC (identical ergonomics 46..55 + circadian 38..45, different motor 0..37!)
        other_ids = (ids + 1) % n_test
        x_bro_np = sample_human_session(protos, other_ids, rng, "normal")
        x_bro_np[:, 38:56] = x_base.cpu().numpy()[:, 38:56]  # EXACT same PC, monitor, DPI, mouse settings, timezone!
        x_bro = torch.from_numpy(x_bro_np).to(device)

        e_base, b_base = model(x_base)
        e_newpc, _ = model(x_newpc)
        e_tired, _ = model(x_tired)
        e_bro, _ = model(x_bro)
        _, b_bot = model(x_bot)

        cos_newpc = (e_base * e_newpc).sum(dim=-1).cpu().numpy()
        cos_tired = (e_base * e_tired).sum(dim=-1).cpu().numpy()
        cos_bro = (e_base * e_bro).sum(dim=-1).cpu().numpy()
        cos_diff = (e_base * torch.roll(e_base, shifts=17, dims=0)).sum(dim=-1).cpu().numpy()

        p_bot_clean = torch.sigmoid(b_base).cpu().numpy()
        p_bot_real = torch.sigmoid(b_bot).cpu().numpy()

    thr = 0.78
    return {
        "newpc_tpr": float((cos_newpc >= thr).mean() * 100.0),
        "tired_tpr": float((cos_tired >= thr).mean() * 100.0),
        "bro_samepc_fp": int((cos_bro >= thr).sum()),
        "diff_fp": int((cos_diff >= thr).sum()),
        "newpc_med_cos": float(np.median(cos_newpc)),
        "bro_max_cos": float(np.max(cos_bro)),
        "bot_tpr": float((p_bot_real >= 0.85).mean() * 100.0),
        "clean_bot_fp": int((p_bot_clean >= 0.85).sum()),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--epochs", type=int, default=42)
    ap.add_argument("--humans", type=int, default=1536)
    ap.add_argument("--steps-per-epoch", type=int, default=120)
    args = ap.parse_args()

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    amp_dtype = torch.bfloat16 if (device.type == "cuda" and torch.cuda.is_bf16_supported()) else torch.float32
    print(f"[TRAIN-V8] Device={device} | AMP={amp_dtype} | Humans={args.humans} | Epochs={args.epochs}", flush=True)

    rng = np.random.default_rng(202608)
    protos = generate_human_prototypes(args.humans, rng)

    model = KryHumanPassportNet(d_model=256, nhead=8, num_layers=6, emb_dim=128).to(device)
    arc = ArcFaceHead(emb_dim=128, num_classes=args.humans, s=28.0, m=0.35).to(device)
    n_params = sum(p.numel() for p in model.parameters())
    print(f"[MODEL] KryHumanPassportNet params={n_params:,} (64-d -> 128-d Unit Sphere + BotHead)", flush=True)

    opt = torch.optim.AdamW(list(model.parameters()) + list(arc.parameters()), lr=6e-4, weight_decay=2e-4)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=args.epochs, eta_min=1e-5)

    best_score = -1.0
    out_path = WEIGHTS_DIR / "kry_human_passport_v8_best.pt"
    t0 = time.time()

    for ep in range(1, args.epochs + 1):
        model.train()
        arc.train()
        tot_loss = 0.0
        for _ in range(args.steps_per_epoch):
            # Sample 64 identities x 4 views (normal, new_pc, tired, sibling-ergo-swapped) = 256 batch + 48 bots
            sel = rng.choice(args.humans, size=64, replace=False)
            x1 = sample_human_session(protos, sel, rng, "normal")
            x2 = sample_human_session(protos, sel, rng, "new_pc")
            x3 = sample_human_session(protos, sel, rng, "tired")
            # Hard-negative view: same human motor, but borrowing ANOTHER human's PC ergonomics & circadian!
            x4 = sample_human_session(protos, sel, rng, "normal")
            donor = rng.choice(args.humans, size=64, replace=True)
            x4[:, 38:56] = protos[donor, 38:56]

            x_hum = np.concatenate([x1, x2, x3, x4], axis=0)
            y_hum = np.concatenate([sel, sel, sel, sel], axis=0)

            bot_ids = rng.choice(args.humans, size=48, replace=False)
            x_bot = sample_human_session(protos, bot_ids, rng, "bot")

            xb = torch.from_numpy(np.concatenate([x_hum, x_bot], axis=0)).to(device)
            yb_id = torch.from_numpy(y_hum).long().to(device)
            yb_bot = torch.cat([
                torch.zeros(len(x_hum), device=device),
                torch.ones(len(x_bot), device=device),
            ])

            opt.zero_grad(set_to_none=True)
            with torch.amp.autocast(device_type=device.type, dtype=amp_dtype, enabled=(device.type == "cuda")):
                emb, bot_logit = model(xb)
                emb_h = emb[:len(x_hum)]
                loss_arc = arc(emb_h, yb_id)
                loss_sup = supcon_loss(emb_h, yb_id, temp=0.09)
                loss_bot = F.binary_cross_entropy_with_logits(bot_logit, yb_bot)
                loss = loss_arc + 0.65 * loss_sup + 0.50 * loss_bot

            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 2.0)
            opt.step()
            tot_loss += float(loss.item())

        sched.step()
        if ep == 1 or ep % 5 == 0 or ep == args.epochs:
            m = audit_model(model, device)
            score = m["newpc_tpr"] + m["tired_tpr"] + m["bot_tpr"] - 15.0 * (m["bro_samepc_fp"] + m["diff_fp"] + m["clean_bot_fp"])
            print(
                f"[Ep {ep:02d}/{args.epochs} | {time.time()-t0:5.1f}s] loss={tot_loss/args.steps_per_epoch:.4f} | "
                f"NewPC_TPR={m['newpc_tpr']:.2f}% (medCos={m['newpc_med_cos']:.3f}) | "
                f"Tired_TPR={m['tired_tpr']:.2f}% | BroSamePC_FP={m['bro_samepc_fp']}/600 (maxCos={m['bro_max_cos']:.3f}) | "
                f"DiffFP={m['diff_fp']}/600 | BotTPR={m['bot_tpr']:.2f}% CleanBotFP={m['clean_bot_fp']}/600",
                flush=True,
            )
            if score > best_score:
                best_score = score
                torch.save({
                    "model_state": model.state_dict(),
                    "d_model": 256,
                    "nhead": 8,
                    "num_layers": 6,
                    "emb_dim": 128,
                    "metrics": m,
                    "params": n_params,
                }, out_path)

    print(f"[SAVED] Best KryHumanPassportNet -> {out_path}", flush=True)


if __name__ == "__main__":
    main()
