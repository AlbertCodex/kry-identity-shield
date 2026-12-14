"""
KRY Identity Shield 1.0 — Backward-Compatible Python ctypes Binding
-------------------------------------------------------------------
Re-exports ShieldClient and C-ABI structures from `sdk/python/kry_identity_shield.py`.
"""

import json
import sys
from pathlib import Path

_SDK_PY = Path(__file__).resolve().parents[2] / "sdk" / "python"
if str(_SDK_PY) not in sys.path:
    sys.path.insert(0, str(_SDK_PY))

from kry_identity_shield import (  # noqa: E402
    KryAsAuditSummary,
    KryAsConfig,
    KryAsServerVerdict,
    ShieldClient as KryAntiSpoofClient,
    ShieldGatewayClient,
)

__all__ = [
    "KryAsConfig",
    "KryAsAuditSummary",
    "KryAsServerVerdict",
    "KryAntiSpoofClient",
    "ShieldGatewayClient",
]

if __name__ == "__main__":
    cli = KryAntiSpoofClient()
    rep = cli.collect_audit()
    print(f"[PY-SDK v{cli.version}] Live KRY_AntiSpoof.dll Audit:", json.dumps(rep, ensure_ascii=True))
