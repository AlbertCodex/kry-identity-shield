"""
KRY Identity Shield 1.0 — Dedicated 8-Model (~101.73M Params) CUDA Neural Sidecar
---------------------------------------------------------------------------------
Loads all 8 hardware identity, anti-spoofing, and behavioral passport models from `ml/weights/`:
  1) INFER_REID           -> KryReIdSiameseV11    (21.19M, 64-anchor Bare-Metal Hardware Re-ID)
  2) INFER                -> KryOmniFoundation24M (23.97M, 72ch x 48t Cross-Feature + MAE-OOD)
  3) INFER_SPOOFER_DNA    -> KrySpooferDnaV6      (2.44M,  44-d Spoofer Attribution + Wave Registry)
  4) INFER_BIO_REID       -> KryBioReIdNet        (3.17M,  26-d Motor Biometrics Human Re-ID)
  5) INFER_GNN_GRAPH      -> KryGraphGnnCluster   (2.97M,  2-Layer GAT for Multi-Hop Ban & Farm Rings)
  6) INFER_HUMAN_PASSPORT -> KryHumanPassportNet  (5.54M,  64-d -> 128-d Cancelable vMF Human Passport)
  7) INFER_ENTANGLED      -> KryEntangledNet      (8.01M,  CLIP-Style Hardware <-> Human Entanglement)
  8) INFER_TITAN_V12      -> KryTitanSpoofNetV12  (34.44M, 96-d 8L SwiGLU Hardware Atlas + Zero-Day MAE-OOD)
"""

import argparse
import socket
import threading
import time
from collections import deque
from pathlib import Path

import numpy as np
import torch

HERE = Path(__file__).resolve().parent
WEIGHTS = HERE / "weights"

from build_dataset_v6_userfirst import CLASSES_V6, FEATURE_NAMES_72
from build_dataset_v7_reid import REID_CLASSES_V7, REID_FEAT_NAMES_36
from build_and_train_v5_models import (
    SPOOFER_DNA_CLASSES, BIO_CLASSES, GNN_ROLES,
    KrySpooferDnaNet, KryBioReIdNet, KryGraphGnnCluster,
)
from train_v6_deepearth_models import REID_FEAT_NAMES_48, SPOOFER_DNA_V6_CLASSES
from train_v8_human_passport_rtx4060 import KryHumanPassportNet
from train_v9_joint_passport_rtx4060 import KryHumanPassportNetV9
from train_v10_entangled_net_rtx4060 import KryEntangledNet, ENTANGLE_CLASSES
from train_v11_silicon_abyss_reid_rtx4060 import CLASSES_V11 as REID_CLASSES_V11
from train_v12_titan_rtx4060 import KryTitanSpoofNetV12, TITAN_CLASSES_15, SUBSYSTEM_NAMES_16

REID_FEAT_NAMES_64 = list(REID_FEAT_NAMES_48) + [
    "V11_GPU_PUF", "V11_CPU_MCU", "V11_CORE_MTX", "V11_SMBIOS_STR",
    "V11_ACPI_FW", "V11_TPM_CAP", "V11_DISP_COL", "V11_BT_RADIO",
    "V11_PCIE_SUB", "V11_MULTI_DRV", "V11_DHCPV6_DUID", "V11_NET_GRV",
    "V11_DRV_STORE", "V11_CBS_SRV", "V11_STRATUM012", "V11_STRATUM3_OS",
]


def parse_kv(line: str) -> dict:
    out = {}
    for tok in line.strip().split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = v
    return out


def extract_top_feature_pairs_idx(feat_attn: torch.Tensor, per_feat_err: torch.Tensor, bidx: int, vec: list[float], top_k: int = 3) -> str:
    attn = feat_attn[bidx].detach().float().cpu().numpy()
    err  = per_feat_err[bidx].detach().float().cpu().numpy()
    v_np = np.asarray(vec[: len(err)], dtype=np.float32)
    imp  = (err * 2.5 + np.abs(v_np) * 0.25)
    top_idx = np.argsort(imp)[::-1][:8]
    pairs, seen = [], set()
    for i in top_idx:
        if imp[i] < 0.08:
            continue
        row = attn[i].copy(); row[i] = -1.0
        for j in np.argsort(row)[::-1][:4]:
            if j == i or imp[j] < 0.06:
                continue
            key = (min(int(i), int(j)), max(int(i), int(j)))
            if key in seen:
                continue
            seen.add(key)
            n1 = FEATURE_NAMES_72[key[0]] if key[0] < len(FEATURE_NAMES_72) else f"f{key[0]}"
            n2 = FEATURE_NAMES_72[key[1]] if key[1] < len(FEATURE_NAMES_72) else f"f{key[1]}"
            pairs.append((float(row[j] * (imp[i] + imp[j])), f"{n1}x{n2}"))
            break
    pairs.sort(reverse=True)
    return "+".join(p[1] for p in pairs[:top_k]) if pairs else "none"


def extract_reid_evidence_idx(tok_weights: torch.Tensor, bidx: int, vec: list[float], top_k: int = 4) -> str:
    w = tok_weights[bidx].detach().float().cpu().numpy()
    v = np.asarray(vec[: len(w)], dtype=np.float32)
    score = w * (v + 0.05)
    names = REID_FEAT_NAMES_64 if len(w) >= 64 else (REID_FEAT_NAMES_48 if len(w) >= 48 else REID_FEAT_NAMES_36)
    evid = []
    for i in np.argsort(score)[::-1]:
        if v[i] < 0.35:
            continue
        name = names[i] if i < len(names) else f"a{i}"
        evid.append(f"{name}({v[i]:.2f})")
        if len(evid) >= top_k:
            break
    return "+".join(evid) if evid else "none"


class DynamicCudaBatcher:
    def __init__(self, fn_batch, gpu_lock: threading.Lock, max_batch: int = 32, coalesce_ms: float = 2.0):
        self.fn_batch = fn_batch
        self.gpu_lock = gpu_lock
        self.max_batch = max_batch
        self.coalesce_s = coalesce_ms / 1000.0
        self.q = deque()
        self.cv = threading.Condition()
        self.stop = False
        threading.Thread(target=self._loop, daemon=True).start()

    def submit(self, item):
        ev = threading.Event()
        box = [None, None]
        with self.cv:
            self.q.append((item, ev, box))
            self.cv.notify()
        ev.wait()
        if box[1] is not None:
            raise box[1]
        return box[0]

    def shutdown(self):
        with self.cv:
            self.stop = True
            self.cv.notify_all()

    def _loop(self):
        while True:
            batch = []
            with self.cv:
                while not self.q and not self.stop:
                    self.cv.wait(timeout=0.2)
                if self.stop and not self.q:
                    return
                deadline = time.perf_counter() + self.coalesce_s
                while len(self.q) < self.max_batch:
                    rem = deadline - time.perf_counter()
                    if rem <= 0:
                        break
                    self.cv.wait(timeout=rem)
                while self.q and len(batch) < self.max_batch:
                    batch.append(self.q.popleft())
            if not batch:
                continue
            try:
                with self.gpu_lock:
                    outs = self.fn_batch([b[0] for b in batch])
                for (_, ev, box), out in zip(batch, outs):
                    box[0] = out
                    ev.set()
            except Exception as exc:
                for _, ev, box in batch:
                    box[1] = exc
                    ev.set()


def load_all_models(device: torch.device):
    from train_rtx4060_v6_foundation import KryOmniFoundation24M
    from train_rtx4060_v7_reid import KryReIdSiamese22M

    found_m, ood_scale, f_tag = None, 0.02, "NONE"
    p_f = WEIGHTS / "kry_rtx4060_v6_foundation_24m_best.pt"
    if p_f.exists():
        ck = torch.load(p_f, map_location=device, weights_only=True)
        ood_scale = float(ck.get("ood_scale", 0.02))
        found_m = KryOmniFoundation24M(
            in_dim=int(ck.get("in_dim", 72)), num_classes=int(ck.get("num_classes", 12)),
            d_model=int(ck.get("d_model", 512)), nhead=8,
            dim_ff=int(ck.get("dim_ff", 1792)), layers=int(ck.get("layers", 6)), max_len=64
        ).to(device)
        found_m.load_state_dict(ck["model"]); found_m.eval()
        with torch.no_grad(): found_m(torch.zeros(1, 48, 72, device=device), need_feat_attn=True)
        f_tag = f"Foundation({sum(p.numel() for p in found_m.parameters())/1e6:.2f}M)"

    reid_m, reid_dim, reid_classes, r_tag = None, 36, REID_CLASSES_V7, "NONE"
    p_r11 = WEIGHTS / "kry_reid_v11_64d_best.pt"
    p_r6  = WEIGHTS / "kry_reid_v6_48d_best.pt"
    p_r   = p_r11 if p_r11.exists() else (p_r6 if p_r6.exists() else (WEIGHTS / "kry_rtx4060_v7_reid_22m_best.pt"))
    if p_r.exists():
        ck = torch.load(p_r, map_location=device, weights_only=True)
        reid_dim = int(ck.get("num_features", 36))
        n_rcls = int(ck.get("num_classes", 8))
        reid_classes = list(ck.get("classes", REID_CLASSES_V11 if n_rcls == 10 else REID_CLASSES_V7))
        reid_m = KryReIdSiamese22M(
            num_features=reid_dim, num_classes=n_rcls,
            d_model=int(ck.get("d_model", 512)), nhead=int(ck.get("nhead", 8)),
            dim_ff=int(ck.get("dim_ff", 2048)), layers=int(ck.get("layers", 6)),
        ).to(device)
        reid_m.load_state_dict(ck["model"]); reid_m.eval()
        with torch.no_grad(): reid_m(torch.zeros(1, reid_dim, device=device))
        r_tag = f"ReID_{reid_dim}d({sum(p.numel() for p in reid_m.parameters())/1e6:.2f}M)"

    dna_m, dna_dim, dna_classes, d_tag = None, 32, SPOOFER_DNA_CLASSES, "NONE"
    p_d6 = WEIGHTS / "kry_spoofer_dna_v6_44d_best.pt"
    p_d  = p_d6 if p_d6.exists() else (WEIGHTS / "kry_spoofer_dna_v5_best.pt")
    if p_d.exists():
        ck = torch.load(p_d, map_location=device, weights_only=True)
        dna_dim = int(ck.get("in_dim", 32))
        n_cls = int(ck.get("num_classes", 8))
        dna_classes = SPOOFER_DNA_V6_CLASSES if n_cls == 10 else SPOOFER_DNA_CLASSES
        dna_m = KrySpooferDnaNet(in_dim=dna_dim, num_classes=n_cls).to(device)
        dna_m.load_state_dict(ck["model"]); dna_m.eval()
        with torch.no_grad(): dna_m(torch.zeros(1, dna_dim, device=device))
        d_tag = f"SpooferDNA_{dna_dim}d({sum(p.numel() for p in dna_m.parameters())/1e6:.2f}M)"

    bio_m, b_tag = None, "NONE"
    p_b = WEIGHTS / "kry_bio_reid_v5_best.pt"
    if p_b.exists():
        ck = torch.load(p_b, map_location=device, weights_only=True)
        bio_m = KryBioReIdNet().to(device); bio_m.load_state_dict(ck["model"]); bio_m.eval()
        with torch.no_grad(): bio_m(torch.zeros(1, 26, device=device))
        b_tag = f"BioReID({sum(p.numel() for p in bio_m.parameters())/1e6:.2f}M)"

    gnn_m, g_tag = None, "NONE"
    p_g = WEIGHTS / "kry_gnn_cluster_v5_best.pt"
    if p_g.exists():
        ck = torch.load(p_g, map_location=device, weights_only=True)
        gnn_m = KryGraphGnnCluster().to(device); gnn_m.load_state_dict(ck["model"]); gnn_m.eval()
        with torch.no_grad(): gnn_m(torch.zeros(1, 4, 16, device=device), torch.eye(4, device=device).unsqueeze(0))
        g_tag = f"GNN_GAT({sum(p.numel() for p in gnn_m.parameters())/1e6:.2f}M)"

    hum_m, hum_is_v9, h_tag = None, False, "NONE"
    p_h9 = WEIGHTS / "kry_human_passport_v9_best.pt"
    p_h8 = WEIGHTS / "kry_human_passport_v8_best.pt"
    if p_h9.exists():
        ck = torch.load(p_h9, map_location=device, weights_only=True)
        hum_m = KryHumanPassportNetV9(
            d_model=int(ck.get("d_model", 256)),
            nhead=int(ck.get("nhead", 8)),
            num_layers=int(ck.get("num_layers", 6)),
            emb_dim=int(ck.get("emb_dim", 128)),
        ).to(device)
        hum_m.load_state_dict(ck["model_state"]); hum_m.eval()
        with torch.no_grad(): hum_m(torch.zeros(1, 64, device=device))
        hum_is_v9 = True
        h_tag = f"HumanPassportV9_vMF({sum(p.numel() for p in hum_m.parameters())/1e6:.2f}M)"
    elif p_h8.exists():
        ck = torch.load(p_h8, map_location=device, weights_only=True)
        hum_m = KryHumanPassportNet(
            d_model=int(ck.get("d_model", 256)),
            nhead=int(ck.get("nhead", 8)),
            num_layers=int(ck.get("num_layers", 6)),
            emb_dim=int(ck.get("emb_dim", 128)),
        ).to(device)
        hum_m.load_state_dict(ck["model_state"]); hum_m.eval()
        with torch.no_grad(): hum_m(torch.zeros(1, 64, device=device))
        h_tag = f"HumanPassport128d({sum(p.numel() for p in hum_m.parameters())/1e6:.2f}M)"

    ent_m, e_tag = None, "NONE"
    p_e = WEIGHTS / "kry_entangled_v10_best.pt"
    if p_e.exists():
        ck = torch.load(p_e, map_location=device, weights_only=True)
        ent_m = KryEntangledNet(
            d_model=int(ck.get("d_model", 256)),
            nhead=int(ck.get("nhead", 8)),
            depth=int(ck.get("depth", 4)),
            latent_dim=int(ck.get("latent_dim", 128)),
        ).to(device)
        ent_m.load_state_dict(ck["model_state"]); ent_m.eval()
        with torch.no_grad(): ent_m(torch.zeros(1, 32, device=device), torch.zeros(1, 64, device=device))
        e_tag = f"EntangledCLIP({sum(p.numel() for p in ent_m.parameters())/1e6:.2f}M)"

    titan_m, titan_ood_scale, titan_classes, t_tag = None, 0.02, TITAN_CLASSES_15, "NONE"
    p_t12 = WEIGHTS / "kry_titan_v12_30m_best.pt"
    if p_t12.exists():
        ck = torch.load(p_t12, map_location=device, weights_only=True)
        titan_ood_scale = float(ck.get("ood_scale", 0.02))
        titan_classes = list(ck.get("classes", TITAN_CLASSES_15))
        titan_m = KryTitanSpoofNetV12(
            in_dim=int(ck.get("in_dim", 96)), n_tokens=int(ck.get("n_tokens", 16)),
            d_model=int(ck.get("d_model", 512)), nhead=int(ck.get("nhead", 8)),
            dim_ff=int(ck.get("dim_ff", 2048)), depth=int(ck.get("depth", 8)),
            num_classes=int(ck.get("num_classes", 15)),
        ).to(device)
        titan_m.load_state_dict(ck["model"]); titan_m.eval()
        with torch.no_grad(): titan_m(torch.zeros(1, 96, device=device), need_attn=True)
        t_tag = f"TitanV12({sum(p.numel() for p in titan_m.parameters())/1e6:.2f}M)"

    return (found_m, ood_scale, f_tag), (reid_m, reid_dim, reid_classes, r_tag), (dna_m, dna_dim, dna_classes, d_tag), (bio_m, b_tag), (gnn_m, g_tag), (hum_m, hum_is_v9, h_tag), (ent_m, e_tag), (titan_m, titan_ood_scale, titan_classes, t_tag)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=47779)
    ap.add_argument("--device", type=str, default="auto", choices=["auto", "cpu", "cuda"])
    args = ap.parse_args()

    device = torch.device("cuda" if (args.device == "cuda" or (args.device == "auto" and torch.cuda.is_available())) else "cpu")
    (found_m, ood_scale, f_tag), (reid_m, reid_dim, reid_classes, r_tag), (dna_m, dna_dim, dna_classes, d_tag), (bio_m, b_tag), (gnn_m, g_tag), (hum_m, hum_is_v9, h_tag), (ent_m, e_tag), (titan_m, titan_ood_scale, titan_classes, t_tag) = load_all_models(device)
    print(f"[KRY-ANTISPOOF-SIDECAR-12.0] {f_tag} | {r_tag} | {d_tag} | {b_tag} | {g_tag} | {h_tag} | {e_tag} | {t_tag} on 127.0.0.1:{args.port}", flush=True)

    spoof_hist: dict[str, deque] = {}
    dna_wave: dict[str, set[str]] = {}
    hist_lock = threading.Lock()
    gpu_lock = threading.Lock()
    stop_evt = threading.Event()

    def batch_reid(items):
        arr = np.asarray(items, dtype=np.float32)
        with torch.no_grad():
            lc, lb, _, tw = reid_m(torch.from_numpy(arr).to(device))
            probs = torch.sigmoid(lb).float().cpu().numpy()
            cids = lc.argmax(-1).cpu().numpy()
        outs = []
        for i, vec in enumerate(items):
            p, cid = float(probs[i]), int(cids[i])
            evid = extract_reid_evidence_idx(tw, i, vec, 4)
            band = "REID_CASCADE_BAN" if p >= 0.90 else ("REID_SHADOW_WATCH" if p >= 0.50 else "REID_DIFF_PC")
            cname = reid_classes[cid] if 0 <= cid < len(reid_classes) else "UNKNOWN"
            outs.append((p, cid, cname, band, evid))
        return outs

    def batch_found(items):
        arr = np.asarray([it[0] for it in items], dtype=np.float32)
        with torch.no_grad():
            lc, lb, rerr, fa, pe = found_m(torch.from_numpy(arr).to(device), need_feat_attn=True)
            probs = torch.sigmoid(lb).float().cpu().numpy()
            cids = lc.argmax(-1).cpu().numpy()
            rerrs = rerr.float().cpu().numpy()
        outs = []
        for i, (_, vec) in enumerate(items):
            p, cid, ood_e = float(probs[i]), int(cids[i]), float(rerrs[i] / max(1e-5, ood_scale))
            pairs = extract_top_feature_pairs_idx(fa, pe, i, vec, 3)
            band = "ML_KICK_SPOOFER" if p >= 0.74 else ("ML_SHADOW_WATCH" if (p >= 0.45 or ood_e >= 0.72) else "ML_CLEAN_ALLOW")
            cname = CLASSES_V6[cid] if 0 <= cid < len(CLASSES_V6) else "UNKNOWN"
            outs.append((p, ood_e, cid, cname, band, pairs))
        return outs

    reid_b = DynamicCudaBatcher(batch_reid, gpu_lock) if reid_m is not None else None
    found_b = DynamicCudaBatcher(batch_found, gpu_lock) if found_m is not None else None

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", args.port))
    srv.listen(64)
    srv.settimeout(0.5)

    def handle(conn: socket.socket):
        try:
            with conn:
                for raw in conn.makefile("r", encoding="utf-8", errors="replace"):
                    line = raw.strip()
                    if not line: continue
                    if line.startswith("SHUTDOWN"):
                        conn.sendall(b"OK BYE\n"); stop_evt.set(); break
                    t0 = time.perf_counter()
                    parts = line.split(" ", 1)
                    cmd, kv = parts[0], parse_kv(parts[1]) if len(parts) > 1 else {}
                    acc = kv.get("account", "unknown")

                    if cmd == "INFER_GNN_GRAPH" and gnn_m is not None:
                        n_nodes = int(kv.get("n", "1")); idx = int(kv.get("idx", "0"))
                        fv = np.asarray([float(x) for x in kv.get("feats", "").split(",") if x], dtype=np.float32).reshape(1, n_nodes, 16)
                        av = np.asarray([float(x) for x in kv.get("adj", "").split(",") if x], dtype=np.float32).reshape(1, n_nodes, n_nodes)
                        with gpu_lock:
                            with torch.no_grad():
                                lr_, lk = gnn_m(torch.from_numpy(fv).to(device), torch.from_numpy(av).to(device))
                                p, rid = float(torch.sigmoid(lk[0, idx]).item()), int(lr_[0, idx].argmax(-1).item())
                        band = "GNN_CLUSTER_ALERT" if p >= 0.80 else ("GNN_SHADOW_WATCH" if p >= 0.45 else "GNN_CLEAN")
                        conn.sendall(f"ML_OK prob={p:.4f} ood=0.000 cls={GNN_ROLES[rid]} clsId={rid} band={band} pairs=nodes={n_nodes} ticks=1 ms={(time.perf_counter()-t0)*1000:.2f}\n".encode())
                    elif cmd == "INFER_REID" and reid_b is not None:
                        vec = [float(x) for x in kv.get("f", "").split(",") if x]
                        vec = (vec + [0.0]*(reid_dim-len(vec))) if len(vec) < reid_dim else vec[:reid_dim]
                        p, cid, cname, band, evid = reid_b.submit(vec)
                        conn.sendall(f"ML_OK prob={p:.4f} ood=0.000 cls={cname} clsId={cid} band={band} pairs={evid} ticks=1 ms={(time.perf_counter()-t0)*1000:.2f}\n".encode())
                    elif cmd == "INFER_SPOOFER_DNA" and dna_m is not None:
                        vec = [float(x) for x in kv.get("f", "").split(",") if x]
                        vec = (vec + [0.0]*(dna_dim-len(vec))) if len(vec) < dna_dim else vec[:dna_dim]
                        with gpu_lock:
                            with torch.no_grad():
                                lc, lb, _ = dna_m(torch.tensor([vec], dtype=torch.float32, device=device))
                                p, cid = float(torch.sigmoid(lb).item()), int(lc.argmax(-1).item())
                        cname = dna_classes[cid] if 0 <= cid < len(dna_classes) else "UNKNOWN"; wh = 0
                        if cid > 0 and p >= 0.70:
                            with hist_lock:
                                s = dna_wave.setdefault(cname, set()); s.add(acc); wh = len(s)
                        band = "SPOOFER_DNA_WAVE" if wh >= 2 else ("SPOOFER_DNA_SINGLE" if (cid > 0 and p >= 0.70) else "SPOOFER_DNA_CLEAN")
                        conn.sendall(f"ML_OK prob={p:.4f} ood=0.000 cls={cname} clsId={cid} band={band} pairs=waveHits={wh} ticks=1 ms={(time.perf_counter()-t0)*1000:.2f}\n".encode())
                    elif cmd == "INFER_HUMAN_PASSPORT" and hum_m is not None:
                        vec = [float(x) for x in kv.get("f", "").split(",") if x]
                        vec = (vec + [0.5]*(64-len(vec))) if len(vec) < 64 else vec[:64]
                        mat = float(kv.get("mat", f"{vec[56]:.2f}"))
                        with gpu_lock:
                            with torch.no_grad():
                                if hum_is_v9:
                                    emb_t, kap_t, bot_logit = hum_m(torch.tensor([vec], dtype=torch.float32, device=device))
                                    kappa = float(kap_t[0].item())
                                else:
                                    emb_t, bot_logit = hum_m(torch.tensor([vec], dtype=torch.float32, device=device))
                                    kappa = mat * 24.0
                                emb_np = emb_t[0].detach().float().cpu().numpy()
                                p_bot = float(torch.sigmoid(bot_logit[0]).item())
                        emb_csv = ",".join(f"{float(v):.4f}" for v in emb_np)
                        if p_bot >= 0.85:
                            cls_n, band = "BOT_SYNTHETIC_OPERATOR", "HUMAN_BOT_GATE"
                        elif kappa < 7.0 or mat < 0.55:
                            cls_n, band = "LOW_CERTAINTY_LEARNER", "HUMAN_DAMPED_ZERO_FP"
                        else:
                            cls_n, band = "HUMAN_VERIFIED_VMF128", "HUMAN_PASSPORT_READY"
                        conn.sendall(f"ML_OK prob={p_bot:.4f} ood={kappa:.3f} cls={cls_n} clsId=0 band={band} pairs={emb_csv} ticks=1 ms={(time.perf_counter()-t0)*1000:.2f}\n".encode())
                    elif cmd == "INFER_TITAN_V12" and titan_m is not None:
                        vec = [float(x) for x in kv.get("f", "").split(",") if x]
                        vec = (vec + [0.0]*(96-len(vec))) if len(vec) < 96 else vec[:96]
                        with gpu_lock:
                            with torch.no_grad():
                                xb = torch.tensor([vec], dtype=torch.float32, device=device)
                                lc, lb, rerr, per_sub, aw = titan_m(xb, need_attn=True)
                                p = float(torch.sigmoid(lb[0]).item())
                                cid = int(lc[0].argmax(-1).item())
                                ood_e = float(rerr[0].item() / max(1e-5, titan_ood_scale))
                                sub_err = per_sub[0].detach().float().cpu().numpy()
                                cls_attn = aw[0, 0, 1:].detach().float().cpu().numpy() if aw is not None else np.ones(16)
                        # Extract top conflicting hardware subsystems for transparent explainability
                        imp = sub_err * 3.0 + cls_attn
                        top_s = [SUBSYSTEM_NAMES_16[int(idx)] for idx in np.argsort(imp)[::-1][:3]]
                        cname = titan_classes[cid] if 0 <= cid < len(titan_classes) else "UNKNOWN"
                        if p >= 0.85 and cid > 0:
                            band = "TITAN_V12_SPOOF_GATE"
                        elif ood_e >= 1.35 or p >= 0.50:
                            band = "TITAN_V12_OOD_SHADOW_WATCH"
                        else:
                            band = "TITAN_V12_CLEAN"
                        conn.sendall(f"ML_OK prob={p:.4f} ood={ood_e:.3f} cls={cname} clsId={cid} band={band} pairs={'+'.join(top_s)} ticks=1 ms={(time.perf_counter()-t0)*1000:.2f}\n".encode())
                    elif cmd == "INFER_ENTANGLED" and ent_m is not None:
                        hw_v = [float(x) for x in kv.get("hw", "").split(",") if x]
                        hum_v = [float(x) for x in kv.get("hum", "").split(",") if x]
                        hw_v = (hw_v + [0.5]*(32-len(hw_v))) if len(hw_v) < 32 else hw_v[:32]
                        hum_v = (hum_v + [0.5]*(64-len(hum_v))) if len(hum_v) < 64 else hum_v[:64]
                        with gpu_lock:
                            with torch.no_grad():
                                lc, lb, ecos, _, _ = ent_m(
                                    torch.tensor([hw_v], dtype=torch.float32, device=device),
                                    torch.tensor([hum_v], dtype=torch.float32, device=device),
                                )
                                p_forge = float(torch.sigmoid(lb[0]).item())
                                cid = int(lc[0].argmax(-1).item())
                                clip_c = float(ecos[0].item())
                        cname = ENTANGLE_CLASSES[cid] if 0 <= cid < len(ENTANGLE_CLASSES) else "UNKNOWN"
                        band = "ENTANGLEMENT_FORGERY_SPIKE" if (p_forge >= 0.78 and cid > 0) else "GENUINE_COUPLED"
                        conn.sendall(f"ML_OK prob={p_forge:.4f} ood={clip_c:.3f} cls={cname} clsId={cid} band={band} pairs=clipCos={clip_c:.3f} ticks=1 ms={(time.perf_counter()-t0)*1000:.2f}\n".encode())
                    elif cmd == "INFER_SELF_BIFURCATION" and hum_m is not None:
                        v1 = [float(x) for x in kv.get("a", "").split(",") if x]
                        v2 = [float(x) for x in kv.get("c", "").split(",") if x]
                        v1 = (v1 + [0.5]*(64-len(v1))) if len(v1) < 64 else v1[:64]
                        v2 = (v2 + [0.5]*(64-len(v2))) if len(v2) < 64 else v2[:64]
                        with gpu_lock:
                            with torch.no_grad():
                                xb = torch.tensor([v1, v2], dtype=torch.float32, device=device)
                                if hum_is_v9:
                                    embs, kaps, _ = hum_m(xb)
                                    min_k = float(min(kaps[0].item(), kaps[1].item()))
                                else:
                                    embs, _ = hum_m(xb)
                                    min_k = 20.0
                                cos_self = float((embs[0] * embs[1]).sum().item())
                        bifurc = (min_k >= 8.0 and cos_self < 0.48)
                        band = "MID_MATCH_SELF_BIFURCATION" if bifurc else "SELF_KINEMATICS_COHERENT"
                        conn.sendall(f"ML_OK prob={max(0.0, 1.0-cos_self):.4f} ood={min_k:.3f} cls={band} clsId={1 if bifurc else 0} band={band} pairs=cos={cos_self:.3f} ticks=2 ms={(time.perf_counter()-t0)*1000:.2f}\n".encode())
                    elif cmd == "INFER_BIO_REID" and bio_m is not None:
                        vec = [float(x) for x in kv.get("f", "").split(",") if x]
                        vec = (vec + [0.0]*(26-len(vec))) if len(vec) < 26 else vec[:26]
                        with gpu_lock:
                            with torch.no_grad():
                                lc, lb = bio_m(torch.tensor([vec], dtype=torch.float32, device=device))
                                p, cid = float(torch.sigmoid(lb).item()), int(lc.argmax(-1).item())
                        band = "BIO_HUMAN_SHADOW_WATCH" if p >= 0.80 else ("BIO_SOFT_ECHO" if p >= 0.50 else "BIO_DIFF_OR_NEW_USER")
                        conn.sendall(f"ML_OK prob={p:.4f} ood=0.000 cls={BIO_CLASSES[cid]} clsId={cid} band={band} pairs=stab={vec[24]:.2f} ticks=1 ms={(time.perf_counter()-t0)*1000:.2f}\n".encode())
                    elif cmd == "INFER" and found_b is not None:
                        vec = [float(x) for x in kv.get("f", "").split(",") if x]
                        vec = (vec + [0.0]*(72-len(vec))) if len(vec) < 72 else vec[:72]
                        with hist_lock:
                            if kv.get("reset") == "1" or acc not in spoof_hist:
                                spoof_hist[acc] = deque(maxlen=48)
                            spoof_hist[acc].append(vec); hist = list(spoof_hist[acc])
                        seq = ([hist[0]]*(48-len(hist)) + hist) if len(hist) < 48 else hist[-48:]
                        p, ood_e, cid, cname, band, pairs = found_b.submit((seq, vec))
                        conn.sendall(f"ML_OK prob={p:.4f} ood={ood_e:.3f} cls={cname} clsId={cid} band={band} pairs={pairs} ticks={len(hist)} ms={(time.perf_counter()-t0)*1000:.2f}\n".encode())
                    else:
                        conn.sendall(b"ML_OK prob=0.0000 ood=0.000 cls=SKIPPED clsId=0 band=ML_CLEAN_ALLOW pairs=none ticks=1 ms=0.01\n")
        except (ConnectionResetError, BrokenPipeError, OSError):
            pass

    while not stop_evt.is_set():
        try: conn, _ = srv.accept()
        except socket.timeout: continue
        except OSError: break
        threading.Thread(target=handle, args=(conn,), daemon=True).start()
    for b in (reid_b, found_b):
        if b: b.shutdown()
    srv.close()


if __name__ == "__main__":
    main()
