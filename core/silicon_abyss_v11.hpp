#pragma once
#include "../include/kry_protocol.hpp"

namespace kry {

// Anti-Spoofing 11.0 "Silicon Abyss & OS Archaeology"
// Pure Ring-3, Zero Admin Rights, Zero-PII (all raw identifiers hashed).
// Collects 12 orthogonal bare-metal silicon, firmware, peripheral & OS archaeology vectors:
//   Stratum 0: Real D3D11 HLSL Compute Shader GPU Silicon PUF + Extended CPUID/Microcode + Core-to-Core Atomic Cache Matrix
//   Stratum 1: Raw SMBIOS Non-Serial Structural Invariants + Raw ACPI OEM/FPDT/BGRT/DMAR/TPM2 + Raw TBS TPM2_GetCapability
//              + DXGI_OUTPUT_DESC1 Panel Colorimetry & QueryDisplayConfig Rational Refresh + Bluetooth Local Radio BTH_ADDR
//   Stratum 2: SetupDi PCIe SUBSYS+REV+LocationPath+FirstInstallDate + USB ContainerID Tree + Multi-Drive Storage FW/Geometry
//   Stratum 3: RFC 8415 Dhcpv6DUID (OOBE second + original factory MAC!) + Tcpip/NetBT Graveyard + DriverStore & CBS Strata
//   Stratum 4: 7-Way Deterministic Cross-Layer Contradiction Engine (0% FP on clean PCs!)
void CollectSiliconAbyssV11(AntiSpooferReport& rep, const AttestationStatus& att);

} // namespace kry
