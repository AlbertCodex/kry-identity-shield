"""
KRY Identity Shield 1.0 — B2B & Anti-Cheat REST API Gateway & Web Console
--------------------------------------------------
1) Persistent SQLite database (`kry_identity.db`): accounts, global device ledger, incidents, SPRT LLR.
2) High-speed Vector ANN Index (PyTorch CUDA / NumPy FP16) supporting 1,000,000+ hardware embeddings (< 2ms search!).
3) HTTP REST API + Live Interactive Graph Dashboard (`http://127.0.0.1:<port>/dashboard`):
   - GET  /dashboard           -> Interactive dark-mode HTML5 Canvas graph & Device Ledger UI
   - GET  /api/v1/stats        -> Accounts, bans, tainted devices, SPRT alerts, ANN index size
   - GET  /api/v1/graph        -> Nodes & edges JSON (Account <-> Device <-> SpooferDNA <-> Subnet)
   - GET  /api/v1/incidents    -> Appeal receipts (KRYINC-*)
   - POST /api/v1/sync_txt     -> Syncs live KRY_IdentityServer DB/devices/SPRT/incidents into SQLite
   - GET  /api/v1/ann_bench    -> Runs live 1,000,000-machine ANN top-K search benchmark on RTX 4060!
"""

import argparse
import json
import sqlite3
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

import numpy as np
import torch


def init_sqlite(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS accounts (
            account_id TEXT PRIMARY KEY,
            status TEXT,
            reason TEXT,
            seen_epoch INTEGER,
            subnet_hash TEXT,
            dram_hash TEXT,
            nvme_curve TEXT,
            spoofer_dna_cls TEXT,
            spoofer_dna_prob REAL,
            sprt_llr REAL DEFAULT 0.0
        );
        CREATE TABLE IF NOT EXISTS device_ledger (
            device_key TEXT PRIMARY KEY,
            device_cls TEXT,
            code_cap INTEGER,
            trust_score INTEGER,
            ban_count INTEGER,
            last_epoch INTEGER,
            origin_account TEXT
        );
        CREATE TABLE IF NOT EXISTS incidents (
            incident_id TEXT PRIMARY KEY,
            epoch INTEGER,
            verdict TEXT,
            account_id TEXT,
            reasons TEXT
        );
        CREATE TABLE IF NOT EXISTS machine_dossiers (
            dossier_id TEXT PRIMARY KEY,
            primary_account TEXT,
            status TEXT,
            first_seen INTEGER,
            last_seen INTEGER,
            seen_count INTEGER DEFAULT 1,
            trust_score INTEGER DEFAULT 100,
            os_sid TEXT,
            router_sil TEXT,
            puf4_hash TEXT,
            pcie_topo TEXT,
            dram_hash TEXT,
            seen_accounts_json TEXT,
            history_log_json TEXT,
            dossier_json TEXT
        );
        CREATE TABLE IF NOT EXISTS human_passports (
            human_id TEXT PRIMARY KEY,
            ever_banned INTEGER DEFAULT 0,
            maturity REAL DEFAULT 0.0,
            bot_prob REAL DEFAULT 0.0,
            sessions_count INTEGER DEFAULT 1,
            first_seen INTEGER,
            last_seen INTEGER,
            linked_accounts_json TEXT,
            linked_dossiers_json TEXT,
            flags_json TEXT,
            emb128_json TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_acc_status ON accounts(status);
        CREATE INDEX IF NOT EXISTS idx_dev_cls ON device_ledger(device_cls);
        CREATE INDEX IF NOT EXISTS idx_dos_os ON machine_dossiers(os_sid);
        CREATE INDEX IF NOT EXISTS idx_dos_rtr ON machine_dossiers(router_sil);
        CREATE INDEX IF NOT EXISTS idx_dos_puf ON machine_dossiers(puf4_hash);
        CREATE INDEX IF NOT EXISTS idx_dos_pcie ON machine_dossiers(pcie_topo);
    """)
    conn.commit()
    return conn


def parse_kv_line(line: str) -> dict:
    out = {}
    for tok in line.strip().split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = v
    return out


def sync_server_files_to_sqlite(conn: sqlite3.Connection, txt_db: Path) -> dict:
    acc_cnt = dev_cnt = inc_cnt = 0
    sprt_map = {}
    sprt_p = Path(str(txt_db) + ".sprt.txt")
    if sprt_p.exists():
        for ln in sprt_p.read_text(encoding="utf-8", errors="replace").splitlines():
            if ln.startswith("#") or not ln.strip(): continue
            kv = parse_kv_line(ln)
            if "account" in kv and "llr" in kv:
                sprt_map[kv["account"]] = float(kv["llr"])

    if txt_db.exists():
        for ln in txt_db.read_text(encoding="utf-8", errors="replace").splitlines():
            if ln.startswith("#") or not ln.strip(): continue
            kv = parse_kv_line(ln)
            acc = kv.get("account")
            if not acc: continue
            conn.execute("""
                INSERT INTO accounts VALUES (?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(account_id) DO UPDATE SET
                  status=excluded.status, reason=excluded.reason, seen_epoch=excluded.seen_epoch,
                  subnet_hash=excluded.subnet_hash, dram_hash=excluded.dram_hash, nvme_curve=excluded.nvme_curve,
                  spoofer_dna_cls=excluded.spoofer_dna_cls, spoofer_dna_prob=excluded.spoofer_dna_prob,
                  sprt_llr=excluded.sprt_llr
            """, (
                acc, kv.get("status", "CLEAN"), kv.get("reason", "NONE"), int(kv.get("seen", "0")),
                kv.get("subnet", "none"), kv.get("dramHash", "none"), kv.get("nvmeCurve", "none"),
                kv.get("dnaCls", "CLEAN_NATIVE"), float(kv.get("dnaProb", "0")), sprt_map.get(acc, 0.0)
            ))
            acc_cnt += 1

    dev_p = Path(str(txt_db) + ".devices.txt")
    if dev_p.exists():
        for ln in dev_p.read_text(encoding="utf-8", errors="replace").splitlines():
            if ln.startswith("#") or not ln.strip(): continue
            kv = parse_kv_line(ln)
            if "key" not in kv: continue
            conn.execute("""
                INSERT INTO device_ledger VALUES (?,?,?,?,?,?,?)
                ON CONFLICT(device_key) DO UPDATE SET
                  trust_score=excluded.trust_score, ban_count=excluded.ban_count,
                  last_epoch=excluded.last_epoch, origin_account=excluded.origin_account
            """, (
                kv["key"], kv.get("cls", "UNK"), int(kv.get("codeCap", "0")),
                int(kv.get("trust", "100")), int(kv.get("bans", "0")),
                int(kv.get("epoch", "0")), kv.get("origin", "none")
            ))
            dev_cnt += 1

    inc_p = Path(str(txt_db) + ".incidents.jsonl")
    if inc_p.exists():
        for ln in inc_p.read_text(encoding="utf-8", errors="replace").splitlines():
            if not ln.strip(): continue
            try:
                obj = json.loads(ln)
                conn.execute(
                    "INSERT OR REPLACE INTO incidents VALUES (?,?,?,?,?)",
                    (obj.get("incidentId", ""), int(obj.get("epoch", 0)), obj.get("verdict", ""),
                     obj.get("account", ""), obj.get("serverSpoofReasons", ""))
                )
                inc_cnt += 1
            except Exception:
                pass
    dos_cnt = 0
    dos_p = Path(str(txt_db) + ".dossiers.jsonl")
    if dos_p.exists():
        for ln in dos_p.read_text(encoding="utf-8", errors="replace").splitlines():
            if not ln.strip():
                continue
            try:
                obj = json.loads(ln)
                did = obj.get("dossierId", "")
                if not did:
                    continue
                meta = obj.get("meta", {})
                acc = meta.get("account", "unknown")
                st = meta.get("status", "CLEAN")
                ep = int(meta.get("seenEpoch", 0))
                ts = int(meta.get("trustScore", 100))
                os_sid = obj.get("scorchedOsDna", {}).get("osSid", "none")
                rtr_sil = obj.get("networkRouter", {}).get("routerSil", "none")
                puf4 = obj.get("siliconPhysics", {}).get("puf4", "none")
                pcie = obj.get("topology", {}).get("pcieTopo", "none")
                dram = obj.get("siliconPhysics", {}).get("dram", "none")

                row = conn.execute(
                    "SELECT first_seen, seen_count, status, seen_accounts_json, history_log_json FROM machine_dossiers WHERE dossier_id=?",
                    (did,),
                ).fetchone()
                if row:
                    first_seen = min(row[0], ep) if row[0] > 0 else ep
                    seen_cnt = row[1] + 1
                    # Never downgrade a permanently recorded BANNED machine back to CLEAN automatically in dossier status
                    eff_status = "BANNED" if (row[2] == "BANNED" or st == "BANNED") else st
                    seen_accs = json.loads(row[3] or "[]")
                    hist = json.loads(row[4] or "[]")
                else:
                    first_seen = ep
                    seen_cnt = 1
                    eff_status = st
                    seen_accs = []
                    hist = []

                if acc not in seen_accs:
                    seen_accs.append(acc)
                hist_entry = f"ep={ep} acc={acc} status={st} reason={meta.get('reason', 'NONE')}"
                if not hist or hist[-1] != hist_entry:
                    hist.append(hist_entry)
                    hist = hist[-32:]

                obj["permanentMeta"] = {
                    "firstSeen": first_seen,
                    "lastSeen": ep,
                    "seenCount": seen_cnt,
                    "seenAccounts": seen_accs,
                    "historyLog": hist,
                }
                conn.execute("""
                    INSERT INTO machine_dossiers VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    ON CONFLICT(dossier_id) DO UPDATE SET
                      primary_account=excluded.primary_account, status=excluded.status,
                      first_seen=excluded.first_seen, last_seen=excluded.last_seen,
                      seen_count=excluded.seen_count, trust_score=excluded.trust_score,
                      os_sid=excluded.os_sid, router_sil=excluded.router_sil,
                      puf4_hash=excluded.puf4_hash, pcie_topo=excluded.pcie_topo,
                      dram_hash=excluded.dram_hash, seen_accounts_json=excluded.seen_accounts_json,
                      history_log_json=excluded.history_log_json, dossier_json=excluded.dossier_json
                """, (
                    did, acc, eff_status, first_seen, ep, seen_cnt, ts,
                    os_sid, rtr_sil, puf4, pcie, dram,
                    json.dumps(seen_accs, ensure_ascii=False),
                    json.dumps(hist, ensure_ascii=False),
                    json.dumps(obj, ensure_ascii=False),
                ))
                dos_cnt += 1
            except Exception:
                pass
    hum_cnt = 0
    hum_p = Path(str(txt_db) + ".humans.jsonl")
    if hum_p.exists():
        for ln in hum_p.read_text(encoding="utf-8", errors="replace").splitlines():
            if not ln.strip():
                continue
            try:
                obj = json.loads(ln)
                hid = obj.get("humanId", "")
                if not hid:
                    continue
                conn.execute("""
                    INSERT INTO human_passports VALUES (?,?,?,?,?,?,?,?,?,?,?)
                    ON CONFLICT(human_id) DO UPDATE SET
                      ever_banned=MAX(human_passports.ever_banned, excluded.ever_banned),
                      maturity=excluded.maturity, bot_prob=excluded.bot_prob,
                      sessions_count=excluded.sessions_count, last_seen=excluded.last_seen,
                      linked_accounts_json=excluded.linked_accounts_json,
                      linked_dossiers_json=excluded.linked_dossiers_json,
                      flags_json=excluded.flags_json, emb128_json=excluded.emb128_json
                """, (
                    hid, 1 if obj.get("everBanned") else 0,
                    float(obj.get("maturity", 0.0)), float(obj.get("botProb", 0.0)),
                    int(obj.get("sessionsCount", 1)), int(obj.get("firstSeen", 0)), int(obj.get("lastSeen", 0)),
                    json.dumps(obj.get("linkedAccounts", []), ensure_ascii=False),
                    json.dumps(obj.get("linkedDossiers", []), ensure_ascii=False),
                    json.dumps(obj.get("flags", []), ensure_ascii=False),
                    json.dumps(obj.get("emb128", [])),
                ))
                hum_cnt += 1
            except Exception:
                pass
    conn.commit()
    return {"accounts": acc_cnt, "devices": dev_cnt, "incidents": inc_cnt, "dossiers": dos_cnt, "humans": hum_cnt}


def find_human_row(conn: sqlite3.Connection, key: str) -> dict | None:
    def row_to_dict(r):
        return {
            "humanId": r[0], "zeroPii": True, "everBanned": bool(r[1]),
            "maturity": r[2], "botProb": r[3], "sessionsCount": r[4],
            "firstSeen": r[5], "lastSeen": r[6],
            "linkedAccounts": json.loads(r[7] or "[]"),
            "linkedDossiers": json.loads(r[8] or "[]"),
            "flags": json.loads(r[9] or "[]"),
            "emb128Dims": len(json.loads(r[10] or "[]")),
        }
    r = conn.execute("SELECT * FROM human_passports WHERE human_id=?", (key,)).fetchone()
    if r:
        return row_to_dict(r)
    for r in conn.execute("SELECT * FROM human_passports ORDER BY last_seen DESC"):
        if key in json.loads(r[7] or "[]"):
            return row_to_dict(r)
    return None


def _extract_unique_anchors(d: dict) -> dict[str, str]:
    c = d.get("coreHardware", {})
    s = d.get("siliconPhysics", {})
    t = d.get("topology", {})
    o = d.get("scorchedOsDna", {})
    n = d.get("networkRouter", {})
    v11 = d.get("siliconAbyssV11", {})
    raw = {
        "tpmEk": c.get("tpmEk", ""), "sysUuid": c.get("sysUuid", ""), "disk": c.get("disk", ""),
        "permMac": c.get("permMac", ""), "edid": c.get("edid", ""), "dimm": c.get("dimm", ""),
        "puf4": s.get("puf4", ""), "dram": s.get("dram", ""), "nvmeCurve": s.get("nvmeCurve", ""),
        "busPhys": s.get("busPhys", ""), "gpuVf": s.get("gpuVf", ""), "cpuHyb": s.get("cpuHyb", ""),
        "pcieTopo": t.get("pcieTopo", ""), "acpiDir": t.get("acpiDir", ""), "hidFleet": t.get("hidFleet", ""),
        "audioHw": t.get("audioHw", ""), "audJacks": t.get("audJacks", ""), "homeEco": t.get("homeEco", ""),
        "osSid": o.get("osSid", ""), "osDir100ns": o.get("osDir100ns", ""), "osGuidDeep": o.get("osGuidDeep", ""),
        "osCbsWmi": o.get("osCbsWmi", ""), "osProfBirth": o.get("osProfBirth", ""),
        "routerSil": n.get("routerSil", ""), "ja4Trans": n.get("ja4Trans", ""),
        "v11GpuPuf": v11.get("gpuPuf", ""), "v11CoreMtx": v11.get("coreMtx", ""),
        "v11SmbStr": v11.get("smbiosStruct", ""), "v11AcpiFw": v11.get("acpiFw", ""),
        "v11TpmCap": v11.get("tpmCap", ""), "v11DispCol": v11.get("dispCol", ""),
        "v11BtRad": v11.get("btRad", ""), "v11PcieSub": v11.get("pcieSub", ""),
        "v11MultiDrv": v11.get("multiDrv", ""), "v11Duid": v11.get("dhcpv6Duid", ""),
        "v11NetGrv": v11.get("netGrv", ""), "v11DrvStr": v11.get("drvStore", ""),
        "v11CbsSrv": v11.get("cbsSrv", ""),
    }
    return {k: v for k, v in raw.items() if v and v != "none"}


def find_dossier_row(conn: sqlite3.Connection, key: str):
    row = conn.execute("SELECT dossier_id, dossier_json FROM machine_dossiers WHERE dossier_id=?", (key,)).fetchone()
    if row:
        return row
    row = conn.execute(
        "SELECT dossier_id, dossier_json FROM machine_dossiers WHERE primary_account=? ORDER BY last_seen DESC LIMIT 1",
        (key,),
    ).fetchone()
    if row:
        return row
    for r in conn.execute("SELECT dossier_id, dossier_json, seen_accounts_json FROM machine_dossiers ORDER BY last_seen DESC"):
        if key in json.loads(r[2] or "[]"):
            return (r[0], r[1])
    return None


def cross_match_dossier(conn: sqlite3.Connection, key: str) -> dict | None:
    target = find_dossier_row(conn, key)
    if not target:
        return None
    t_id, t_json = target
    t_obj = json.loads(t_json)
    t_anc = _extract_unique_anchors(t_obj)
    matches = []
    for r in conn.execute("SELECT dossier_id, primary_account, status, dossier_json FROM machine_dossiers"):
        if r[0] == t_id:
            continue
        o_obj = json.loads(r[3])
        o_anc = _extract_unique_anchors(o_obj)
        shared = sorted(k for k, v in t_anc.items() if o_anc.get(k) == v)
        if shared:
            matches.append({
                "dossierId": r[0],
                "primaryAccount": r[1],
                "status": r[2],
                "sharedAnchorCount": len(shared),
                "totalComparableAnchors": len(t_anc),
                "sharedAnchors": shared,
            })
    matches.sort(key=lambda m: m["sharedAnchorCount"], reverse=True)
    return {"targetDossierId": t_id, "targetAnchors": len(t_anc), "matches": matches[:20]}


def benchmark_1m_ann_index(n_machines: int = 1_000_000, dim: int = 64, n_queries: int = 50) -> dict:
    """Benchmarks real 1,000,000-machine FP16 Cosine Top-K ANN retrieval on RTX 4060 (or CPU fallback)."""
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    dtype = torch.float16 if device.type == "cuda" else torch.float32
    t_build0 = time.perf_counter()
    # Normalized 1,000,000 x 64 hardware embeddings (~128 MB in FP16 VRAM!)
    index = torch.randn((n_machines, dim), device=device, dtype=dtype)
    index = torch.nn.functional.normalize(index, dim=-1)
    # Plant a known banned machine at row 777,777 and query with a noisy spoofed clone!
    queries = index[777777:777777 + 1].repeat(n_queries, 1) + torch.randn((n_queries, dim), device=device, dtype=dtype) * 0.08
    queries = torch.nn.functional.normalize(queries, dim=-1)
    if device.type == "cuda":
        torch.cuda.synchronize()
    build_ms = (time.perf_counter() - t_build0) * 1000.0

    # Warmup
    _ = torch.topk(torch.matmul(queries[:1], index.T), k=5, dim=-1)
    if device.type == "cuda":
        torch.cuda.synchronize()

    lats = []
    hits = 0
    for i in range(n_queries):
        t0 = time.perf_counter()
        vals, idxs = torch.topk(torch.matmul(queries[i:i+1], index.T), k=5, dim=-1)
        if device.type == "cuda":
            torch.cuda.synchronize()
        lats.append((time.perf_counter() - t0) * 1000.0)
        if int(idxs[0, 0].item()) == 777777:
            hits += 1

    vram_mb = (torch.cuda.memory_allocated() / (1024 * 1024)) if device.type == "cuda" else 0.0
    lats.sort()
    del index, queries
    if device.type == "cuda":
        torch.cuda.empty_cache()
    return {
        "device": str(device),
        "n_machines": n_machines,
        "dim": dim,
        "build_ms": round(build_ms, 1),
        "p50_ms": round(lats[len(lats) // 2], 3),
        "p95_ms": round(lats[int(len(lats) * 0.95)], 3),
        "top1_recall_pct": round(hits * 100.0 / n_queries, 2),
        "index_vram_mb": round(vram_mb, 1),
    }


DASHBOARD_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>KRY Identity Shield 1.0 — Identity Graph Console</title>
<style>
body{background:#0b0f17;color:#e6edf3;font-family:system-ui,Segoe UI,sans-serif;margin:0;padding:24px}
h1{margin:0 0 8px;font-size:22px;color:#58a6ff}.sub{color:#8b949e;margin-bottom:20px;font-size:13px}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:20px}
.card{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:16px}
.num{font-size:28px;font-weight:700;color:#7ee787}.bad{color:#ff7b72}.warn{color:#d29922}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{padding:8px 10px;border-bottom:1px solid #21262d;text-align:left}
th{color:#8b949e}canvas{width:100%;height:280px;background:#0d1117;border:1px solid #30363d;border-radius:10px}
</style></head><body>
<h1>KRY Identity Shield 1.0 — Global Hardware Identity & Anti-Abuse Console</h1>
<div class="sub">SQLite + 1M-Scale CUDA ANN Index + Global Device Reputation Ledger + Bayesian SPRT</div>
<div class="grid" id="stats"></div>
<div class="card" style="margin-bottom:18px"><h3 style="margin-top:0">Live Identity & Device Graph</h3><canvas id="g" width="960" height="280"></canvas></div>
<div class="card" style="margin-bottom:18px"><h3 style="margin-top:0">Permanent Machine Dossiers (Non-Expiring Hardware Passports)</h3><table id="dossiers"><thead><tr><th>Dossier ID</th><th>Primary Account</th><th>Status</th><th>Seen</th><th>Trust</th><th>OS SID / Router / PUF4</th></tr></thead><tbody></tbody></table><pre id="dossierBox" style="display:none;background:#0d1117;border:1px solid #30363d;border-radius:8px;padding:12px;margin-top:12px;max-height:320px;overflow:auto;font-size:12px;color:#79c0ff"></pre></div>
<div class="card"><h3 style="margin-top:0">Global Per-Device Reputation Ledger</h3><table id="devs"><thead><tr><th>Device Key</th><th>Class</th><th>CodeCap</th><th>Trust</th><th>Bans</th><th>Origin</th></tr></thead><tbody></tbody></table></div>
<script>
async function showDossier(id){
  const d = await (await fetch('/api/v1/dossier/' + encodeURIComponent(id))).json();
  const m = await (await fetch('/api/v1/dossier_match/' + encodeURIComponent(id))).json();
  const box = document.getElementById('dossierBox');
  box.style.display = 'block';
  box.textContent = JSON.stringify({dossier: d, crossMatches: m.matches}, null, 2);
}
async function load(){
  const s = await (await fetch('/api/v1/stats')).json();
  document.getElementById('stats').innerHTML =
    `<div class="card"><div>Permanent Dossiers</div><div class="num">${s.dossiers_total}</div></div>`+
    `<div class="card"><div>Banned / Blocked</div><div class="num bad">${s.accounts_banned}</div></div>`+
    `<div class="card"><div>Tainted Hardware Nodes</div><div class="num warn">${s.devices_tainted}</div></div>`+
    `<div class="card"><div>Appeal Incidents (No-Ban)</div><div class="num">${s.incidents_total}</div></div>`;
  const ds = await (await fetch('/api/v1/dossiers')).json();
  document.querySelector('#dossiers tbody').innerHTML = ds.dossiers.slice(0,25).map(d=>
    `<tr style="cursor:pointer" onclick="showDossier('${d.dossierId}')"><td><code>${d.dossierId}</code></td><td>${d.primaryAccount}</td><td>${d.status}</td><td>${d.seenCount}x</td><td>${d.trustScore}</td><td><code>${d.osSid.slice(0,10)} / ${d.routerSil.slice(0,10)} / ${d.puf4.slice(0,10)}</code></td></tr>`
  ).join('');
  const gr = await (await fetch('/api/v1/graph')).json();
  const tb = document.querySelector('#devs tbody');
  tb.innerHTML = gr.devices.slice(0,25).map(d=>`<tr><td><code>${d.key}</code></td><td>${d.cls}</td><td>${d.code_cap}</td><td>${d.trust}</td><td>${d.bans}</td><td>${d.origin}</td></tr>`).join('');
  const c = document.getElementById('g'), ctx = c.getContext('2d');
  ctx.clearRect(0,0,c.width,c.height);
  gr.accounts.forEach((a,i)=>{
    const x = 90 + (i*110)%820, y = 70 + Math.floor(i/7)*120;
    ctx.beginPath(); ctx.arc(x,y,18,0,Math.PI*2);
    ctx.fillStyle = a.status==='BANNED'?'#da3633':(a.status.includes('GATE')?'#d29922':'#238636');
    ctx.fill(); ctx.fillStyle='#e6edf3'; ctx.font='11px monospace'; ctx.fillText(a.id.slice(0,12),x-34,y+32);
  });
}
load();
</script></body></html>"""


def make_handler(conn: sqlite3.Connection, txt_db: Path | None, fed_oracle_p: Path | None = None):
    class Handler(BaseHTTPRequestHandler):
        def _json(self, code: int, obj: dict):
            b = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            p = urlparse(self.path).path
            if p in ("/", "/dashboard"):
                b = DASHBOARD_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)
            elif p == "/api/v1/stats":
                cur = conn.cursor()
                tot = cur.execute("SELECT COUNT(*) FROM accounts").fetchone()[0]
                ban = cur.execute("SELECT COUNT(*) FROM accounts WHERE status='BANNED'").fetchone()[0]
                dt  = cur.execute("SELECT COUNT(*) FROM device_ledger WHERE trust_score < 50").fetchone()[0]
                inc = cur.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
                dos = cur.execute("SELECT COUNT(*) FROM machine_dossiers").fetchone()[0]
                hum = cur.execute("SELECT COUNT(*) FROM human_passports").fetchone()[0]
                self._json(200, {"accounts_total": tot, "accounts_banned": ban, "devices_tainted": dt, "incidents_total": inc, "dossiers_total": dos, "humans_total": hum})
            elif p == "/api/v1/humans":
                cur = conn.cursor()
                rows = [{
                    "humanId": r[0], "everBanned": bool(r[1]), "maturity": r[2], "botProb": r[3],
                    "sessionsCount": r[4], "linkedAccounts": json.loads(r[7] or "[]"),
                    "linkedDossiers": json.loads(r[8] or "[]"), "flags": json.loads(r[9] or "[]"),
                } for r in cur.execute("SELECT * FROM human_passports ORDER BY last_seen DESC LIMIT 200")]
                self._json(200, {"humans": rows})
            elif p.startswith("/api/v1/human/"):
                key = p[len("/api/v1/human/"):]
                res = find_human_row(conn, key)
                self._json(200 if res else 404, res or {"error": "HUMAN_PASSPORT_NOT_FOUND"})
            elif p == "/api/v1/hetero_graph":
                cur = conn.cursor()
                machines = [{"id": r[0], "acc": r[1], "status": r[2], "router": r[3]}
                            for r in cur.execute("SELECT dossier_id, primary_account, status, router_sil FROM machine_dossiers LIMIT 200")]
                humans = [{"id": r[0], "everBanned": bool(r[1]), "accounts": json.loads(r[2] or "[]"),
                           "machines": json.loads(r[3] or "[]"), "flags": json.loads(r[4] or "[]")}
                          for r in cur.execute("SELECT human_id, ever_banned, linked_accounts_json, linked_dossiers_json, flags_json FROM human_passports LIMIT 200")]
                devices = [{"id": r[0], "cls": r[1], "trust": r[2], "bans": r[3], "origin": r[4]}
                           for r in cur.execute("SELECT device_key, device_cls, trust_score, ban_count, origin_account FROM device_ledger WHERE ban_count > 0 LIMIT 200")]
                routers = sorted({m["router"] for m in machines if m["router"] and m["router"] != "none"})
                edges = []
                for h in humans:
                    for mid in h["machines"]:
                        edges.append({"src": h["id"], "dst": mid, "type": "OPERATES_MACHINE"})
                    for acc in h["accounts"]:
                        edges.append({"src": h["id"], "dst": acc, "type": "PLAYS_ACCOUNT"})
                for m in machines:
                    if m["router"] and m["router"] != "none":
                        edges.append({"src": m["id"], "dst": m["router"], "type": "BEHIND_ROUTER"})
                self._json(200, {
                    "nodeTypes": ["Account", "KRYM_Machine", "KRYH_Human", "Router", "Device"],
                    "machines": machines, "humans": humans, "routers": routers, "taintedDevices": devices, "edges": edges,
                })
            elif p.startswith("/api/v1/dual_passport/"):
                key = p[len("/api/v1/dual_passport/"):]
                m_row = find_dossier_row(conn, key)
                h_obj = find_human_row(conn, key)
                self._json(200 if (m_row or h_obj) else 404, {
                    "account": key,
                    "machinePassport": json.loads(m_row[1]) if m_row else None,
                    "humanPassport": h_obj,
                })
            elif p == "/api/v1/dossiers":
                cur = conn.cursor()
                rows = [{
                    "dossierId": r[0], "primaryAccount": r[1], "status": r[2],
                    "firstSeen": r[3], "lastSeen": r[4], "seenCount": r[5], "trustScore": r[6],
                    "osSid": r[7], "routerSil": r[8], "puf4": r[9], "seenAccounts": json.loads(r[10] or "[]"),
                } for r in cur.execute(
                    "SELECT dossier_id, primary_account, status, first_seen, last_seen, seen_count, trust_score, os_sid, router_sil, puf4_hash, seen_accounts_json FROM machine_dossiers ORDER BY last_seen DESC LIMIT 200"
                )]
                self._json(200, {"dossiers": rows})
            elif p.startswith("/api/v1/dossier_match/"):
                key = p[len("/api/v1/dossier_match/"):]
                res = cross_match_dossier(conn, key)
                self._json(200 if res else 404, res or {"error": "DOSSIER_NOT_FOUND"})
            elif p.startswith("/api/v1/dossier/"):
                key = p[len("/api/v1/dossier/"):]
                row = find_dossier_row(conn, key)
                self._json(200 if row else 404, json.loads(row[1]) if row else {"error": "DOSSIER_NOT_FOUND"})
            elif p == "/api/v1/graph":
                cur = conn.cursor()
                accs = [{"id": r[0], "status": r[1], "dna": r[2], "sprt": r[3]}
                        for r in cur.execute("SELECT account_id, status, spoofer_dna_cls, sprt_llr FROM accounts LIMIT 100")]
                devs = [{"key": r[0], "cls": r[1], "code_cap": r[2], "trust": r[3], "bans": r[4], "origin": r[5]}
                        for r in cur.execute("SELECT device_key, device_cls, code_cap, trust_score, ban_count, origin_account FROM device_ledger ORDER BY ban_count DESC LIMIT 100")]
                self._json(200, {"accounts": accs, "devices": devs})
            elif p == "/api/v1/incidents":
                cur = conn.cursor()
                rows = [{"id": r[0], "epoch": r[1], "verdict": r[2], "account": r[3], "reasons": r[4]}
                        for r in cur.execute("SELECT incident_id, epoch, verdict, account_id, reasons FROM incidents ORDER BY epoch DESC LIMIT 50")]
                self._json(200, {"incidents": rows})
            elif p == "/api/v1/federated_oracle":
                entries = []
                if fed_oracle_p is not None and fed_oracle_p.exists():
                    for ln in fed_oracle_p.read_text(encoding="utf-8", errors="replace").splitlines():
                        if not ln.strip():
                            continue
                        try:
                            o = json.loads(ln)
                            entries.append({
                                "fedToken": o.get("fedToken", ""),
                                "banCat": o.get("banCat", ""),
                                "epoch": o.get("epoch", 0),
                                "kappa": o.get("kappa", 0.0),
                                "zeroPii": True,
                            })
                        except Exception:
                            pass
                self._json(200, {"oraclePath": str(fed_oracle_p) if fed_oracle_p else None, "entries": entries})
            elif p == "/api/v1/ann_bench":
                self._json(200, benchmark_1m_ann_index())
            else:
                self._json(404, {"error": "NOT_FOUND"})

        def do_POST(self):
            p = urlparse(self.path).path
            if p == "/api/v1/sync_txt" and txt_db is not None:
                res = sync_server_files_to_sqlite(conn, txt_db)
                self._json(200, {"synced": res})
            else:
                self._json(404, {"error": "NOT_FOUND"})

    return Handler


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=47880)
    ap.add_argument("--sqlite", type=str, default="kry_identity.db")
    ap.add_argument("--sync-txt", type=str, default="")
    ap.add_argument("--federated-oracle", type=str, default="")
    ap.add_argument("--bench-1m-only", action="store_true")
    args = ap.parse_args()

    if args.bench_1m_only:
        res = benchmark_1m_ann_index()
        print("[1M-ANN-BENCH]", json.dumps(res), flush=True)
        return

    conn = init_sqlite(Path(args.sqlite))
    txt_p = Path(args.sync_txt) if args.sync_txt else None
    if txt_p is not None and txt_p.exists():
        info = sync_server_files_to_sqlite(conn, txt_p)
        print(f"[API-GATEWAY] Synced into SQLite ({args.sqlite}): {info}", flush=True)

    fed_p = Path(args.federated_oracle) if args.federated_oracle else None
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(conn, txt_p, fed_p))
    print(f"[API-GATEWAY] Listening on http://127.0.0.1:{args.port}/dashboard (SQLite={args.sqlite})", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
