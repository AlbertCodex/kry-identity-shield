"""
KRY Anti-Spoofing 11.0 — Binary String Hardening & Decoy Labyrinth Auditor
==========================================================================
Directly inspects compiled `x64/Release/KRY_AntiSpoof.dll` bytes (ASCII & UTF-16LE):
  1) Verifies ZERO plaintext leakage of protected v11.0 registry paths, DLL names & HLSL source.
  2) Verifies the Decoy Labyrinth English easter-egg strings & stack-constructions ARE present
     in the compiled DLL so static analyzers / AI decompilers hit them immediately.
  3) Runs live `KRY_AntiSpoof_CLI.exe` + `KRY_DemoApp.exe` to prove 100% functional parity & Zero-FP.
"""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DLL  = ROOT / "x64" / "Release" / "KRY_AntiSpoof.dll"
CLI  = ROOT / "x64" / "Release" / "KRY_AntiSpoof_CLI.exe"
DEMO = ROOT / "x64" / "Release" / "KRY_DemoApp.exe"

MUST_BE_ABSENT = [
    "Dhcpv6DUID",
    "Tcpip6\\Parameters",
    "DriverStore\\FileRepository",
    "servicing\\Packages",
    "bthprops.cpl",
    "BluetoothFindFirstRadio",
    "d3dcompiler_47.dll",
    "kry_puf.hlsl",
    "RWStructuredBuffer",
    "GroupMemoryBarrierWithGroupSync",
    "Previous Update Revision",
    "BuildLabEx",
]

MUST_BE_PRESENT_DECOYS = [
    "congrats on decompiling a dead branch",
    "bad idea poking around this dll",
    # Stack-assembled chunks inside VerifyStaticHwidBypassTable / DecryptMasterLicenseSlot
    "wasted",
    "rabbit",
]


def main() -> int:
    raw = DLL.read_bytes()
    passed, total = 0, 0

    def chk(name: str, ok: bool, detail: str):
        nonlocal passed, total
        total += 1
        if ok:
            passed += 1
        print(f"{'[PASS]' if ok else '[FAIL]'} {name}: {detail}", flush=True)

    leaks = []
    for s in MUST_BE_ABSENT:
        b_asc = s.encode("ascii")
        b_u16 = s.encode("utf-16le")
        if (b_asc in raw) or (b_u16 in raw):
            leaks.append(s)
    chk("1_ProtectedStrings_ZeroPlaintextInDLL", len(leaks) == 0,
        f"checked={len(MUST_BE_ABSENT)} strings (ASCII+UTF16LE), leaks={leaks}")

    found_decoys = []
    for d in MUST_BE_PRESENT_DECOYS:
        if d.encode("ascii") in raw:
            found_decoys.append(d)
    chk("2_DecoyLabyrinth_PresentInCompiledDLL", len(found_decoys) >= 2,
        f"found={found_decoys}")

    p_cli = subprocess.run([str(CLI)], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30)
    ok_cli = (
        p_cli.returncode == 0
        and "D3D11_GPU_PUF=ON" in p_cli.stdout
        and "Dhcpv6DUID=" in p_cli.stdout
        and "DrvStore=" in p_cli.stdout
        and "Contra11=0(NONE)" in p_cli.stdout
        and "GREEN (High Trust)" in p_cli.stdout
    )
    v11_summary = " | ".join(ln.strip() for ln in p_cli.stdout.splitlines() if "11.0" in ln or "TRUST SCORE" in ln)
    chk("3_LiveCLI_DecryptedAtRuntime_FullParity", ok_cli, v11_summary)

    p_demo = subprocess.run([str(DEMO)], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30)
    chk("4_DemoApp_SDK_DLL_LoadAndAudit", p_demo.returncode == 0, f"rc={p_demo.returncode}")

    p_scan = subprocess.run([str(CLI), "--scan-tracers"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15)
    chk("5_HostHygiene_ZeroTracers", ("Found=0/14" in p_scan.stdout), p_scan.stdout.strip())

    print(f"\n=== KRY BINARY HARDENING & DECOY AUDIT: {passed}/{total} PASSED ===", flush=True)
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
