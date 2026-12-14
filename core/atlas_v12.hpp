#pragma once
#include "../include/kry_protocol.hpp"
#include <array>
#include <vector>

namespace kry {

// Anti-Spoofing 12.0 "Hardware Atlas & Titan V12"
// Pure Ring-3, Zero Admin Rights, Zero-FP on real-world OEM quirks (Gigabyte/ASUS/MSI/ASRock/Dell/HP/Lenovo,
// Win11 VBS/WSL2, VMware/Hyper-V/MuMu, WireGuard/WARP VPN, AMD fTPM uncached EKCert).
//   1) Disk-Backed Ring-3 HWID API Inline-Hook Integrity Scanner (12 critical Win32/NT APIs vs System32 PE on disk)
//   2) Real-World Motherboard OEM Quirk & Vendor Consistency Graph (PCIe SUBSYS <-> ACPI OEM <-> SMBIOS)
//   3) Real-World SSD Vendor Serial Grammar Validator (Samsung/WD/Crucial/Kingston/SK Hynix/Kioxia-Toshiba/Sabrent)
//   4) Physical NIC PCIe Vendor <-> MAC OUI Coherence Audit
//   5) 96-d Unified Pre-Launch + Real-Time Feature Builder for KryTitanSpoofNetV12 (30M+ params CUDA Transformer)
void CollectHardwareAtlasV12(AntiSpooferReport& rep,
                             const AttestationStatus& att,
                             const std::vector<DeviceNode>& devices);

std::array<float, 96> BuildTitanFeatureVec96(const AntiSpooferReport& rep,
                                             const AttestationStatus& att,
                                             int legacyDrvCount,
                                             bool ntSplit,
                                             bool hiveAnom);

} // namespace kry
