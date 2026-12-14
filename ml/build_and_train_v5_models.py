"""
KRY Anti-Spoofing 5.0 - Train 3 Specialized Neural Engines on NVIDIA RTX 4060 (~2.2 min total!)
-----------------------------------------------------------------------------------------------
1) KrySpooferDnaNet   (~2.6M params): 32-d Spoofer DNA Attribution + 64-d Wave Clustering Embedding
2) KryBioReIdNet      (~3.2M params): 26-d Behavioral Motor Biometrics Human Re-ID (New-PC-User Zero-FP damped!)
3) KryGraphGnnCluster (~2.8M params): 2-Layer Multi-Head Graph Attention Network (GAT) for 5+ Hop & Farm Detection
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

SPOOFER_DNA_CLASSES = [
    "CLEAN_NATIVE",
    "SPOOFER_SECHEX_UM",
    "SPOOFER_METAMORPH_BYOVD",
    "SPOOFER_BYTECORUM_KM",
    "SPOOFER_ACROZI_EFI",
    "SPOOFER_PRIVATE_BOOTKIT_A",
    "SPOOFER_PRIVATE_BOOTKIT_B",
    "SPOOFER_CLOUD_VM_FARM",
]

BIO_CLASSES = [
    "DIFF_HUMAN",
    "NEW_PC_USER_UNSTABLE",
    "SAME_HUMAN_DRIFTED",
    "SAME_HUMAN_CONFIRMED",
]

GNN_ROLES = [
    "CLEAN_SOLO",
    "CLEAN_CAFE_NAT",
    "FARM_MULTIACCOUNT_NODE",
    "SHIP_OF_THESEUS_5HOP",
    "SHARED_SPOOFER_RING",
]


# ===================== MODEL 1: KrySpooferDnaNet (~2.6M params) =====================
class KrySpooferDnaNet(nn.Module):
    def __init__(self, in_dim: int = 32, num_classes: int = 8, d_model: int = 256, nhead: int = 8, dim_ff: int = 1024, layers: int = 3):
        super().__init__()
        self.tok_weight = nn.Parameter(torch.randn(in_dim, d_model) * 0.04)
        self.tok_bias   = nn.Parameter(torch.zeros(in_dim, d_model))
        self.cls_tok    = nn.Parameter(torch.randn(1, 1, d_model) * 0.02)
        enc = nn.TransformerEncoderLayer(
            d_model=d_model, nhead=nhead, dim_feedforward=dim_ff,
            dropout=0.08, activation="gelu", batch_first=True, norm_first=True
        )
        self.encoder = nn.TransformerEncoder(enc, num_layers=layers)
        self.norm = nn.LayerNorm(d_model)
        self.dna_proj = nn.Sequential(nn.Linear(d_model, 128), nn.GELU(), nn.Linear(128, 64))
        self.head_cls = nn.Linear(d_model, num_classes)
        self.head_bin = nn.Linear(d_model, 1)

    def forward(self, x: torch.Tensor):
        B = x.size(0)
        tok = x.unsqueeze(-1) * self.tok_weight.unsqueeze(0) + self.tok_bias.unsqueeze(0)
        cls = self.cls_tok.expand(B, -1, -1)
        h = self.encoder(torch.cat([cls, tok], dim=1))
        z = self.norm(h[:, 0])
        emb = F.normalize(self.dna_proj(z), dim=-1)
        return self.head_cls(z), self.head_bin(z).squeeze(-1), emb


# ===================== MODEL 2: KryBioReIdNet (~3.2M params) =====================
class KryBioReIdNet(nn.Module):
    def __init__(self, in_dim: int = 26, num_classes: int = 4, d_model: int = 256, nhead: int = 8, dim_ff: int = 1024, layers: int = 4):
        super().__init__()
        self.tok_weight = nn.Parameter(torch.randn(in_dim, d_model) * 0.04)
        self.tok_bias   = nn.Parameter(torch.zeros(in_dim, d_model))
        self.cls_tok    = nn.Parameter(torch.randn(1, 1, d_model) * 0.02)
        enc = nn.TransformerEncoderLayer(
            d_model=d_model, nhead=nhead, dim_feedforward=dim_ff,
            dropout=0.08, activation="gelu", batch_first=True, norm_first=True
        )
        self.encoder = nn.TransformerEncoder(enc, num_layers=layers)
        self.norm = nn.LayerNorm(d_model)
        self.head_cls = nn.Linear(d_model, num_classes)
        self.head_bin = nn.Linear(d_model, 1)

    def forward(self, x: torch.Tensor):
        B = x.size(0)
        tok = x.unsqueeze(-1) * self.tok_weight.unsqueeze(0) + self.tok_bias.unsqueeze(0)
        cls = self.cls_tok.expand(B, -1, -1)
        h = self.encoder(torch.cat([cls, tok], dim=1))
        z = self.norm(h[:, 0])
        return self.head_cls(z), self.head_bin(z).squeeze(-1)


# ===================== MODEL 3: KryGraphGnnCluster (2-Layer GAT, ~2.8M params) =====================
class DenseGatLayer(nn.Module):
    def __init__(self, d_model: int = 384, nhead: int = 8, dropout: float = 0.08):
        super().__init__()
        self.nhead = nhead
        self.dh = d_model // nhead
        self.q_proj = nn.Linear(d_model, d_model)
        self.k_proj = nn.Linear(d_model, d_model)
        self.v_proj = nn.Linear(d_model, d_model)
        self.o_proj = nn.Linear(d_model, d_model)
        self.edge_bias = nn.Linear(1, nhead)
        self.norm1 = nn.LayerNorm(d_model)
        self.norm2 = nn.LayerNorm(d_model)
        self.ffn = nn.Sequential(
            nn.Linear(d_model, d_model * 3), nn.GELU(), nn.Dropout(dropout), nn.Linear(d_model * 3, d_model)
        )
        self.drop = nn.Dropout(dropout)

    def forward(self, x: torch.Tensor, adj: torch.Tensor):
        # x: [B, N, D], adj: [B, N, N] in [0, 1] (0 = no edge, >0 = weighted edge, diagonal = 1)
        B, N, D = x.shape
        h = self.norm1(x)
        q = self.q_proj(h).view(B, N, self.nhead, self.dh).transpose(1, 2)
        k = self.k_proj(h).view(B, N, self.nhead, self.dh).transpose(1, 2)
        v = self.v_proj(h).view(B, N, self.nhead, self.dh).transpose(1, 2)

        scores = torch.matmul(q, k.transpose(-2, -1)) / (self.dh ** 0.5)
        eb = self.edge_bias(adj.unsqueeze(-1)).permute(0, 3, 1, 2)
        scores = scores + eb
        mask = (adj <= 1e-4).unsqueeze(1)
        scores = scores.masked_fill(mask, -1e4)
        attn = torch.softmax(scores, dim=-1)
        out = torch.matmul(self.drop(attn), v).transpose(1, 2).contiguous().view(B, N, D)
        x = x + self.drop(self.o_proj(out))
        x = x + self.drop(self.ffn(self.norm2(x)))
        return x


class KryGraphGnnCluster(nn.Module):
    def __init__(self, in_dim: int = 16, num_roles: int = 5, d_model: int = 384, nhead: int = 8):
        super().__init__()
        self.in_proj = nn.Sequential(nn.Linear(in_dim, d_model), nn.LayerNorm(d_model), nn.GELU())
        self.gat1 = DenseGatLayer(d_model, nhead)
        self.gat2 = DenseGatLayer(d_model, nhead)
        self.norm = nn.LayerNorm(d_model)
        self.head_role = nn.Linear(d_model, num_roles)
        self.head_risk = nn.Linear(d_model, 1)

    def forward(self, x: torch.Tensor, adj: torch.Tensor):
        h = self.in_proj(x)
        h = self.gat1(h, adj)
        h = self.gat2(h, adj)
        h = self.norm(h)
        return self.head_role(h), self.head_risk(h).squeeze(-1)


def train_spoofer_dna():
    print("\n================ [1/3] TRAINING KrySpooferDnaNet (Spoofer Attribution Engine) ================", flush=True)
    rng = np.random.default_rng(5001)
    N = 64000
    X = np.zeros((N, 32), dtype=np.float32)
    yc = np.zeros(N, dtype=np.int64)
    yb = np.zeros(N, dtype=np.float32)

    # Distinct spoofer DNA fingerprints across 8 classes
    per = N // 8
    for cid in range(8):
        sl = slice(cid * per, (cid + 1) * per)
        yc[sl] = cid
        yb[sl] = 0.0 if cid == 0 else 1.0
        if cid == 0:  # CLEAN_NATIVE (includes benign VPN, BIOS fTPM resetCnt>0, missing EKCert, normal DRAM/NVMe!)
            X[sl, 9]  = (rng.random(per) < 0.35).astype(np.float32)  # benign BIOS-update fTPM resetCnt>0!
            X[sl, 10] = (rng.random(per) < 0.25).astype(np.float32)  # occasional missing EKCert on consumer mobo
            X[sl, 17] = (rng.random(per) < 0.15).astype(np.float32)  # occasional benign Win update hiveAnom
            X[sl, 26] = (rng.random(per) < 0.28).astype(np.float32)  # benign VPN
            X[sl, 28] = rng.uniform(0.0, 0.35, per)
            X[sl, 29] = rng.uniform(0.10, 0.72, per)
            X[sl, 30] = rng.uniform(0.05, 0.55, per)
        elif cid == 1:  # SPOOFER_SECHEX_UM (WMI/Reg mismatch + MAC mismatch + low entropy UUID)
            X[sl, 0] = (rng.random(per) < 0.85).astype(np.float32)
            X[sl, 5] = 1.0; X[sl, 6] = 1.0; X[sl, 7] = 1.0
            X[sl, 16] = (rng.random(per) < 0.75).astype(np.float32)
            X[sl, 29] = rng.uniform(0.25, 0.70, per)
        elif cid == 2:  # SPOOFER_METAMORPH_BYOVD (BYOVD + PCR1 mismatch + LAA MAC + cleaner)
            X[sl, 1] = 1.0; X[sl, 11] = 1.0; X[sl, 14] = 1.0; X[sl, 15] = 1.0
            X[sl, 18] = (rng.random(per) < 0.80).astype(np.float32)
            X[sl, 29] = rng.uniform(0.25, 0.70, per)
        elif cid == 3:  # SPOOFER_BYTECORUM_KM (fTPM reset + ACPI conflict + MountedDevices split + WinSAT wipe)
            X[sl, 2] = 1.0; X[sl, 4] = 1.0; X[sl, 9] = 1.0; X[sl, 14] = 1.0
            X[sl, 19] = (rng.random(per) < 0.85).astype(np.float32)
            X[sl, 21] = (rng.random(per) < 0.85).astype(np.float32)
        elif cid == 4:  # SPOOFER_ACROZI_EFI (SecureBoot/NoIntegrity + CtrlSysInfo split + ACPI conflict + LowEnt UUID)
            X[sl, 0] = 1.0; X[sl, 2] = 1.0; X[sl, 3] = 1.0; X[sl, 12] = 1.0; X[sl, 13] = 1.0
        elif cid == 5:  # SPOOFER_PRIVATE_BOOTKIT_A (Clean WMI/Disk, BUT fTPM reset + WinSAT conflict + SetupAPI wiped + Timer jitter + HiveAnom)
            X[sl, 9] = 1.0; X[sl, 17] = 1.0; X[sl, 19] = 1.0; X[sl, 20] = 1.0; X[sl, 22] = 1.0; X[sl, 31] = 1.0
            X[sl, 28] = rng.uniform(0.35, 0.85, per)
        elif cid == 6:  # SPOOFER_PRIVATE_BOOTKIT_B (PEB unlink + ModuleStomp/SleepObf + NT split + TPM emu)
            X[sl, 8] = 1.0; X[sl, 16] = 1.0; X[sl, 23] = 1.0
            X[sl, 24] = (rng.random(per) < 0.75).astype(np.float32)
            X[sl, 25] = (rng.random(per) < 0.75).astype(np.float32)
        else:           # SPOOFER_CLOUD_VM_FARM (GPU sw emu + no EKCert + extreme DRAM/NVMe timing + VPN/Datacenter)
            X[sl, 8] = (rng.random(per) < 0.80).astype(np.float32)
            X[sl, 10] = 1.0; X[sl, 26] = 1.0; X[sl, 27] = 1.0
            X[sl, 29] = rng.uniform(0.78, 1.0, per)
            X[sl, 30] = rng.uniform(0.75, 1.0, per)

    perm = rng.permutation(N)
    X, yc, yb = X[perm], yc[perm], yb[perm]
    split = int(N * 0.85)
    tr_ld = DataLoader(TensorDataset(torch.from_numpy(X[:split]), torch.from_numpy(yc[:split]), torch.from_numpy(yb[:split])), batch_size=256, shuffle=True)
    va_ld = DataLoader(TensorDataset(torch.from_numpy(X[split:]), torch.from_numpy(yc[split:]), torch.from_numpy(yb[split:])), batch_size=512)

    m = KrySpooferDnaNet().to(DEVICE)
    n_params = sum(p.numel() for p in m.parameters())
    opt = torch.optim.AdamW(m.parameters(), lr=6e-4, weight_decay=1e-2)
    for ep in range(1, 5):
        m.train()
        for xb, ycb, ybb in tr_ld:
            xb, ycb, ybb = xb.to(DEVICE), ycb.to(DEVICE), ybb.to(DEVICE)
            opt.zero_grad(set_to_none=True)
            with torch.amp.autocast("cuda", dtype=torch.bfloat16):
                lc, lb, _ = m(xb)
                bce = F.binary_cross_entropy_with_logits(lb, ybb, reduction="none")
                w = torch.where(ybb < 0.5, torch.full_like(ybb, 10.0), torch.ones_like(ybb))
                loss = F.cross_entropy(lc, ycb) + (bce * w).mean()
            loss.backward()
            opt.step()
    m.eval()
    preds, probs, ys, ybs = [], [], [], []
    with torch.no_grad():
        for xb, ycb, ybb in va_ld:
            lc, lb, _ = m(xb.to(DEVICE))
            preds.append(lc.argmax(-1).cpu().numpy())
            probs.append(torch.sigmoid(lb).cpu().numpy())
            ys.append(ycb.numpy()); ybs.append(ybb.numpy())
    pr, pb, yt, ybt = np.concatenate(preds), np.concatenate(probs), np.concatenate(ys), np.concatenate(ybs)
    acc = (pr == yt).mean() * 100.0
    fp = int((pb[ybt < 0.5] >= 0.70).sum())
    tpr = (pb[ybt > 0.5] >= 0.70).mean() * 100.0
    print(f"  [SpooferDNA] Params={n_params:,} ({n_params/1e6:.2f}M) | ClsAcc={acc:.2f}% | TPR={tpr:.2f}% | CleanFP={fp}/{int((ybt<0.5).sum())}", flush=True)
    torch.save({"model": m.state_dict(), "params": n_params, "classes": SPOOFER_DNA_CLASSES}, HERE / "kry_spoofer_dna_v5_best.pt")


def train_bio_reid():
    print("\n================ [2/3] TRAINING KryBioReIdNet (Behavioral Motor Biometrics Human Re-ID) ================", flush=True)
    rng = np.random.default_rng(5002)
    N = 72000
    X = np.zeros((N, 26), dtype=np.float32)
    yc = np.zeros(N, dtype=np.int64)
    yb = np.zeros(N, dtype=np.float32)

    counts = [24000, 16000, 14000, 18000]  # Heavy negative + New-PC-User unstable coverage!
    idx = 0
    for cid, cnt in enumerate(counts):
        sl = slice(idx, idx + cnt)
        yc[sl] = cid
        yb[sl] = 0.0 if cid <= 1 else (0.78 if cid == 2 else 1.0)
        if cid == 0:    # DIFF_HUMAN (two distinct people, stable motor patterns, different vectors!)
            a = rng.uniform(0.10, 0.90, (cnt, 24)).astype(np.float32)
            b = rng.uniform(0.10, 0.90, (cnt, 24)).astype(np.float32)
            stab = rng.uniform(0.55, 0.98, cnt).astype(np.float32)
        elif cid == 1:  # NEW_PC_USER_UNSTABLE (brand-new PC learner whose motor pattern is unstable -> ZERO-FP!)
            a = rng.uniform(0.15, 0.85, (cnt, 24)).astype(np.float32)
            # Even if randomly close to someone, low motorStability (<0.44) MUST suppress!
            b = np.clip(a + rng.normal(0.0, 0.14, (cnt, 24)).astype(np.float32), 0.0, 1.0)
            stab = rng.uniform(0.08, 0.43, cnt).astype(np.float32)
        elif cid == 2:  # SAME_HUMAN_DRIFTED (same person months later / slight DPI or new mousepad drift)
            a = rng.uniform(0.15, 0.85, (cnt, 24)).astype(np.float32)
            b = np.clip(a + rng.normal(0.0, 0.065, (cnt, 24)).astype(np.float32), 0.0, 1.0)
            stab = rng.uniform(0.58, 0.95, cnt).astype(np.float32)
        else:           # SAME_HUMAN_CONFIRMED (same person on brand-new $2000 PC!)
            a = rng.uniform(0.15, 0.85, (cnt, 24)).astype(np.float32)
            b = np.clip(a + rng.normal(0.0, 0.032, (cnt, 24)).astype(np.float32), 0.0, 1.0)
            stab = rng.uniform(0.68, 0.99, cnt).astype(np.float32)

        sim = np.exp(-np.abs(a - b) / 0.10)
        cos = (a * b).sum(axis=1) / (np.linalg.norm(a, axis=1) * np.linalg.norm(b, axis=1) + 1e-6)
        X[sl, 0:24] = sim
        X[sl, 24]   = stab
        X[sl, 25]   = cos
        idx += cnt

    perm = rng.permutation(N)
    X, yc, yb = X[perm], yc[perm], yb[perm]
    split = int(N * 0.85)
    tr_ld = DataLoader(TensorDataset(torch.from_numpy(X[:split]), torch.from_numpy(yc[:split]), torch.from_numpy(yb[:split])), batch_size=256, shuffle=True)
    va_ld = DataLoader(TensorDataset(torch.from_numpy(X[split:]), torch.from_numpy(yc[split:]), torch.from_numpy(yb[split:])), batch_size=512)

    m = KryBioReIdNet().to(DEVICE)
    n_params = sum(p.numel() for p in m.parameters())
    opt = torch.optim.AdamW(m.parameters(), lr=5e-4, weight_decay=1e-2)
    for ep in range(1, 5):
        m.train()
        for xb, ycb, ybb in tr_ld:
            xb, ycb, ybb = xb.to(DEVICE), ycb.to(DEVICE), ybb.to(DEVICE)
            opt.zero_grad(set_to_none=True)
            with torch.amp.autocast("cuda", dtype=torch.bfloat16):
                lc, lb = m(xb)
                bce = F.binary_cross_entropy_with_logits(lb, ybb, reduction="none")
                w = torch.where(ybb < 0.1, torch.full_like(ybb, 12.0), torch.ones_like(ybb))
                loss = F.cross_entropy(lc, ycb) * 0.4 + (bce * w).mean()
            loss.backward()
            opt.step()
    m.eval()
    probs, yts, ybs = [], [], []
    with torch.no_grad():
        for xb, ycb, ybb in va_ld:
            _, lb = m(xb.to(DEVICE))
            probs.append(torch.sigmoid(lb).cpu().numpy())
            yts.append(ycb.numpy()); ybs.append(ybb.numpy())
    pb, yt, ybt = np.concatenate(probs), np.concatenate(yts), np.concatenate(ybs)
    new_user_fp = int((pb[yt == 1] >= 0.70).sum())
    diff_fp = int((pb[yt == 0] >= 0.70).sum())
    same_tpr = (pb[yt == 3] >= 0.85).mean() * 100.0
    print(f"  [BioReID] Params={n_params:,} ({n_params/1e6:.2f}M) | SameHumanTPR@0.85={same_tpr:.2f}% | DiffHumanFP={diff_fp} | NewPCUserFP={new_user_fp}", flush=True)
    torch.save({"model": m.state_dict(), "params": n_params, "classes": BIO_CLASSES}, HERE / "kry_bio_reid_v5_best.pt")


def train_gnn_cluster():
    print("\n================ [3/3] TRAINING KryGraphGnnCluster (2-Layer GAT for 5-Hop & Farms) ================", flush=True)
    rng = np.random.default_rng(5003)
    # 12,000 synthetic heterogeneous graphs of 12 nodes each (node features = 16-d, weighted adjacency = 12x12)
    # Node feat layout (16-d):
    # [0] is_banned, [1] trust_deficit, [2] spoofer_dna_prob, [3] spoofer_dna_id/8,
    # [4] device_taint_ratio, [5] bio_reid_score, [6] sprt_llr/10, [7] subnet_ban_ratio,
    # [8] ood_energy/5, [9] silicon_ann_max_sim, [10] degree/12, [11] is_fresh_account,
    # [12] ftpm_reset, [13] cleaner_wipe, [14] vm_suspect, [15] reserved
    G = 12000
    N_NODES = 12
    Xg = np.zeros((G, N_NODES, 16), dtype=np.float32)
    Ag = np.zeros((G, N_NODES, N_NODES), dtype=np.float32)
    yr = np.zeros((G, N_NODES), dtype=np.int64)
    yk = np.zeros((G, N_NODES), dtype=np.float32)

    for g in range(G):
        Ag[g] = np.eye(N_NODES, dtype=np.float32)
        mode = g % 5
        if mode == 0:  # CLEAN_SOLO
            Xg[g, :, 1] = rng.uniform(0.0, 0.15, N_NODES)
            Xg[g, :, 9] = rng.uniform(0.0, 0.25, N_NODES)
            yr[g, :] = 0; yk[g, :] = 0.0
        elif mode == 1:  # CLEAN_CAFE_NAT (1 banned customer + 11 innocent cafe PCs on same subnet -> ZERO-FP!)
            Xg[g, 0, 0] = 1.0; Xg[g, 0, 1] = 0.9; Xg[g, 0, 4] = 0.8
            Xg[g, 1:, 7] = rng.uniform(0.15, 0.35, N_NODES - 1)  # shared cafe subnet ONLY!
            Xg[g, 1:, 9] = rng.uniform(0.05, 0.28, N_NODES - 1)  # different silicon crystals!
            # Weak subnet-only edges (0.20) between cafe PCs
            Ag[g, :, :] = 0.20
            np.fill_diagonal(Ag[g], 1.0)
            yr[g, 0] = 2; yk[g, 0] = 1.0
            yr[g, 1:] = 1; yk[g, 1:] = 0.0  # Innocent cafe PCs MUST stay 0.0!
        elif mode == 2:  # FARM_MULTIACCOUNT_NODE (8 accounts sharing silicon ANN + Device Ledger + fresh accounts!)
            k_farm = int(rng.integers(5, 10))
            Xg[g, 0, 0] = 1.0
            Xg[g, :k_farm, 4] = rng.uniform(0.45, 0.95, k_farm)
            Xg[g, :k_farm, 9] = rng.uniform(0.75, 0.99, k_farm)
            Xg[g, :k_farm, 11] = 1.0
            Xg[g, :k_farm, 10] = k_farm / 12.0
            for i in range(k_farm):
                for j in range(k_farm):
                    if i != j:
                        Ag[g, i, j] = rng.uniform(0.70, 0.98)
            yr[g, :k_farm] = 2; yk[g, :k_farm] = 1.0
            yr[g, k_farm:] = 0; yk[g, k_farm:] = 0.0
        elif mode == 3:  # SHIP_OF_THESEUS_5HOP (Chain 0->1->2->3->4->5 where node 0 is BANNED & each hop swaps 1 part!)
            Xg[g, 0, 0] = 1.0; Xg[g, 0, 4] = 0.85
            chain_len = 6
            for i in range(chain_len):
                Xg[g, i, 4] = rng.uniform(0.35, 0.75)
                Xg[g, i, 9] = rng.uniform(0.62, 0.92)
                Xg[g, i, 12] = 1.0 if i >= 2 else 0.0
                if i + 1 < chain_len:
                    w = rng.uniform(0.72, 0.95)
                    Ag[g, i, i + 1] = w
                    Ag[g, i + 1, i] = w
            yr[g, :chain_len] = 3; yk[g, :chain_len] = 1.0
            yr[g, chain_len:] = 0; yk[g, chain_len:] = 0.0
        else:            # SHARED_SPOOFER_RING (6 unrelated PCs all running the EXACT same private spoofer DNA!)
            ring = 6
            dna_id = rng.integers(2, 7) / 8.0
            Xg[g, 0, 0] = 1.0
            Xg[g, :ring, 2] = rng.uniform(0.80, 0.99, ring)
            Xg[g, :ring, 3] = dna_id
            Xg[g, :ring, 13] = 1.0
            for i in range(ring):
                for j in range(ring):
                    if i != j:
                        Ag[g, i, j] = rng.uniform(0.75, 0.95)  # Spoofer DNA similarity edge!
            yr[g, :ring] = 4; yk[g, :ring] = 1.0
            yr[g, ring:] = 0; yk[g, ring:] = 0.0

    split = int(G * 0.85)
    tr_ld = DataLoader(TensorDataset(torch.from_numpy(Xg[:split]), torch.from_numpy(Ag[:split]), torch.from_numpy(yr[:split]), torch.from_numpy(yk[:split])), batch_size=128, shuffle=True)
    va_ld = DataLoader(TensorDataset(torch.from_numpy(Xg[split:]), torch.from_numpy(Ag[split:]), torch.from_numpy(yr[split:]), torch.from_numpy(yk[split:])), batch_size=256)

    m = KryGraphGnnCluster().to(DEVICE)
    n_params = sum(p.numel() for p in m.parameters())
    opt = torch.optim.AdamW(m.parameters(), lr=4e-4, weight_decay=1e-2)
    for ep in range(1, 6):
        m.train()
        for xb, ab, yrb, ykb in tr_ld:
            xb, ab, yrb, ykb = xb.to(DEVICE), ab.to(DEVICE), yrb.to(DEVICE), ykb.to(DEVICE)
            opt.zero_grad(set_to_none=True)
            with torch.amp.autocast("cuda", dtype=torch.bfloat16):
                lr_, lk = m(xb, ab)
                bce = F.binary_cross_entropy_with_logits(lk, ykb, reduction="none")
                w = torch.where(ykb < 0.5, torch.full_like(ykb, 12.0), torch.ones_like(ykb))
                loss = F.cross_entropy(lr_.view(-1, 5), yrb.view(-1)) * 0.5 + (bce * w).mean()
            loss.backward()
            opt.step()
    m.eval()
    probs, roles, yks = [], [], []
    with torch.no_grad():
        for xb, ab, yrb, ykb in va_ld:
            _, lk = m(xb.to(DEVICE), ab.to(DEVICE))
            probs.append(torch.sigmoid(lk).cpu().numpy())
            roles.append(yrb.numpy()); yks.append(ykb.numpy())
    pb, rl, yk_a = np.concatenate(probs), np.concatenate(roles), np.concatenate(yks)
    cafe_fp = int((pb[rl == 1] >= 0.70).sum())
    solo_fp = int((pb[rl == 0] >= 0.70).sum())
    hop5_tpr = (pb[rl == 3] >= 0.80).mean() * 100.0
    farm_tpr = (pb[rl == 2] >= 0.80).mean() * 100.0
    ring_tpr = (pb[rl == 4] >= 0.80).mean() * 100.0
    print(f"  [GNN-GAT] Params={n_params:,} ({n_params/1e6:.2f}M) | FarmTPR={farm_tpr:.2f}% | 5HopTPR={hop5_tpr:.2f}% | SpoofRingTPR={ring_tpr:.2f}% | CafeFP={cafe_fp} | SoloFP={solo_fp}", flush=True)
    torch.save({"model": m.state_dict(), "params": n_params, "roles": GNN_ROLES}, HERE / "kry_gnn_cluster_v5_best.pt")


if __name__ == "__main__":
    t0 = time.time()
    train_spoofer_dna()
    train_bio_reid()
    train_gnn_cluster()
    print(f"\n[DONE] All 3 Anti-Spoofing 5.0 Neural Models trained & saved in {time.time()-t0:.1f}s!", flush=True)
