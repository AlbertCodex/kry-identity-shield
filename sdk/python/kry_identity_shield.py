"""
KRY Identity Shield 1.0 — Official Python SDK & B2B REST Client
---------------------------------------------------------------
Provides two drop-in clients:
  1) ShieldClient        — Local Windows ctypes wrapper for KRY_AntiSpoof.dll
                           (pure Ring-3 hardware audit + Zero-Trust server verification)
  2) ShieldGatewayClient — Lightweight stdlib HTTP REST client for the B2B API Gateway
                           (no third-party dependencies required)
"""

from __future__ import annotations

import ctypes
import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


class KryAsConfig(ctypes.Structure):
    _fields_ = [
        ("preset", ctypes.c_int),
        ("requireUserConsent", ctypes.c_int),
        ("tracerSandboxDir", ctypes.c_char_p),
        ("moduleMask", ctypes.c_uint32),
        ("tenantSalt", ctypes.c_char_p),
        ("shadowObserveOnly", ctypes.c_int),
    ]


class KryAsAuditSummary(ctypes.Structure):
    _fields_ = [
        ("trustScore", ctypes.c_int),
        ("spooferDetected", ctypes.c_int),
        ("hypervisorOrVmRisk", ctypes.c_int),
        ("tpmHardwarePresent", ctypes.c_int),
        ("tpmEkCaPinned", ctypes.c_int),
        ("pcieSlotCount", ctypes.c_int),
        ("acpiTableCount", ctypes.c_int),
        ("hidFleetCount", ctypes.c_int),
        ("audioEndpointCount", ctypes.c_int),
        ("deviceLedgerTokenCount", ctypes.c_int),
        ("moduleStompTampered", ctypes.c_int),
        ("sleepObfSuspects", ctypes.c_int),
        ("isGuestVm", ctypes.c_int),
        ("osBirthAnchorsCollected", ctypes.c_int),
        ("dmaRiskScore", ctypes.c_int),
        ("isCloudOrRemotePc", ctypes.c_int),
        ("loaderPaleoScore", ctypes.c_int),
        ("memTripwireTripped", ctypes.c_int),
        ("vpnSplitRouteDetected", ctypes.c_int),
        ("hidDualInjectionSuspected", ctypes.c_int),
        ("dramRowMissNs", ctypes.c_double),
        ("nvme4kP50Us", ctypes.c_double),
        ("bioMotorStability", ctypes.c_double),
        ("dmaBusJitterRatio", ctypes.c_double),
        ("humanMotorMaturity", ctypes.c_double),
        ("tremor8To12HzRatio", ctypes.c_double),
        ("compositeHardwareId", ctypes.c_char * 65),
        ("dramSiliconHash", ctypes.c_char * 32),
        ("nvmeCurveHash", ctypes.c_char * 32),
        ("siliconPuf4Hash", ctypes.c_char * 32),
        ("guestVmType", ctypes.c_char * 32),
        ("humanBehavDigest", ctypes.c_char * 32),
        ("hidCrystalSyncHash", ctypes.c_char * 32),
        ("lowestCategory", ctypes.c_char * 48),
        ("primaryReason", ctypes.c_char * 160),
        ("apiHooksDetected", ctypes.c_int),
        ("atlasContradictions", ctypes.c_int),
        ("boardOem", ctypes.c_char * 32),
    ]


class KryAsServerVerdict(ctypes.Structure):
    _fields_ = [
        ("decision", ctypes.c_int),
        ("exitCode", ctypes.c_int),
        ("trustScore", ctypes.c_int),
        ("summary", ctypes.c_char * 256),
    ]


class ShieldClient:
    PRESET_RELAXED = 0
    PRESET_BALANCED = 1
    PRESET_COMPETITIVE = 2
    PRESET_HARDCORE = 3

    DECISION_ALLOW = 0
    DECISION_SHADOW_WATCH = 1
    DECISION_GATE_REMEDIATE = 2
    DECISION_GATE_DISABLE_SPOOFER = 3
    DECISION_BLOCK_REID_OR_BAN = 4
    DECISION_ERROR = 5
    DECISION_GATE_EXIT_VM = 6
    DECISION_GATE_EXIT_CLOUD_PC = 7

    def __init__(
        self,
        dll_path: str | Path | None = None,
        preset: int = PRESET_COMPETITIVE,
        shadow_observe_only: bool = False,
        tenant_salt: str | None = None,
        module_mask: int = 0,
        tracer_sandbox_dir: str | None = None,
    ):
        if dll_path is None:
            dll_path = Path(__file__).resolve().parents[2] / "x64" / "Release" / "KRY_AntiSpoof.dll"
        self.dll = ctypes.CDLL(str(dll_path))

        self.dll.KryAsGetVersionString.argtypes = []
        self.dll.KryAsGetVersionString.restype = ctypes.c_char_p
        self.dll.KryAsDecisionName.argtypes = [ctypes.c_int]
        self.dll.KryAsDecisionName.restype = ctypes.c_char_p
        self.dll.KryAsInit.argtypes = [ctypes.POINTER(KryAsConfig)]
        self.dll.KryAsInit.restype = ctypes.c_int
        self.dll.KryAsCollectAudit.argtypes = [ctypes.POINTER(KryAsAuditSummary)]
        self.dll.KryAsCollectAudit.restype = ctypes.c_int
        self.dll.KryAsFormatAuditJson.argtypes = [ctypes.POINTER(KryAsAuditSummary), ctypes.c_char_p, ctypes.c_int]
        self.dll.KryAsFormatAuditJson.restype = ctypes.c_int
        self.dll.KryAsVerifyWithServer.argtypes = [
            ctypes.c_char_p,
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.POINTER(KryAsServerVerdict),
        ]
        self.dll.KryAsVerifyWithServer.restype = ctypes.c_int
        self.dll.KryAsScanPostBanTracers.argtypes = [ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int)]
        self.dll.KryAsScanPostBanTracers.restype = ctypes.c_int
        self.dll.KryAsPurgePostBanTracers.argtypes = []
        self.dll.KryAsPurgePostBanTracers.restype = ctypes.c_int

        cfg = KryAsConfig(
            preset=int(preset),
            requireUserConsent=1,
            tracerSandboxDir=tracer_sandbox_dir.encode("utf-8") if tracer_sandbox_dir else None,
            moduleMask=int(module_mask),
            tenantSalt=tenant_salt.encode("utf-8") if tenant_salt else None,
            shadowObserveOnly=1 if shadow_observe_only else 0,
        )
        if not self.dll.KryAsInit(ctypes.byref(cfg)):
            raise RuntimeError("KRY Identity Shield: KryAsInit failed")

    @property
    def version(self) -> str:
        raw = self.dll.KryAsGetVersionString()
        return raw.decode("utf-8", errors="ignore") if raw else "1.0.0"

    def decision_name(self, decision: int) -> str:
        raw = self.dll.KryAsDecisionName(int(decision))
        return raw.decode("utf-8", errors="ignore") if raw else "UNKNOWN"

    def collect_audit(self) -> dict[str, Any]:
        s = KryAsAuditSummary()
        if not self.dll.KryAsCollectAudit(ctypes.byref(s)):
            raise RuntimeError("KRY Identity Shield: KryAsCollectAudit failed")
        buf = ctypes.create_string_buffer(4096)
        self.dll.KryAsFormatAuditJson(ctypes.byref(s), buf, 4096)
        data = json.loads(buf.value.decode("utf-8"))
        data["sdkVersion"] = self.version
        data["compositeHardwareId"] = s.compositeHardwareId.decode("utf-8", errors="ignore")
        data["dramSiliconHash"] = s.dramSiliconHash.decode("utf-8", errors="ignore")
        data["nvmeCurveHash"] = s.nvmeCurveHash.decode("utf-8", errors="ignore")
        data["siliconPuf4Hash"] = s.siliconPuf4Hash.decode("utf-8", errors="ignore")
        data["boardOem"] = s.boardOem.decode("utf-8", errors="ignore")
        return data

    def verify_with_server(
        self,
        host: str,
        port: int,
        account_id: str,
        consent: bool = True,
        seconds: int = 3,
    ) -> dict[str, Any]:
        v = KryAsServerVerdict()
        self.dll.KryAsVerifyWithServer(
            host.encode("utf-8"),
            int(port),
            account_id.encode("utf-8"),
            1 if consent else 0,
            int(seconds),
            ctypes.byref(v),
        )
        return {
            "decision": v.decision,
            "decisionName": self.decision_name(v.decision),
            "exitCode": v.exitCode,
            "trustScore": v.trustScore,
            "summary": v.summary.decode("utf-8", errors="ignore"),
            "allowed": v.decision in (self.DECISION_ALLOW, self.DECISION_SHADOW_WATCH),
        }


class ShieldGatewayClient:
    """Zero-dependency HTTP REST client for the KRY Identity Shield 1.0 B2B API Gateway."""

    def __init__(self, base_url: str = "http://127.0.0.1:8080", api_key: str = "KRY_B2B_API_KEY_2026", timeout: float = 10.0):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout

    def _req(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"X-API-Key": self.api_key}
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(f"{self.base_url}{path}", data=data, headers=headers, method=method)
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def health(self) -> dict[str, Any]:
        return self._req("GET", "/api/v1/health")

    def list_dossiers(self) -> dict[str, Any]:
        return self._req("GET", "/api/v1/dossiers")

    def list_humans(self) -> dict[str, Any]:
        return self._req("GET", "/api/v1/humans")

    def list_federated_oracle(self) -> dict[str, Any]:
        return self._req("GET", "/api/v1/federated_oracle")

    def ban_account(self, account_id: str, reason: str = "B2B_POLICY_VIOLATION") -> dict[str, Any]:
        return self._req("POST", "/api/v1/ban", {"account": account_id, "reason": reason})


if __name__ == "__main__":
    client = ShieldClient()
    audit = client.collect_audit()
    print(f"[KRY-SHIELD-PY {client.version}] Live Audit:", json.dumps(audit, ensure_ascii=True))
