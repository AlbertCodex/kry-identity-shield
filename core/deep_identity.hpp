#pragma once
#include "../include/kry_protocol.hpp"

namespace kry {

// Anti-Spoofing 4.0: Massive Pure User-Mode Unique Hardware & Peripheral Identity Telemetry
// Collects 10+ high-uniqueness physical/topology/peripheral dimensions + Per-Device Ledger tokens:
//   1. PCIe Bus/Device/Function & Subsystem Topology Tree (SetupAPI)
//   2. Full ACPI Table Directory & Exact Table-Size Vector (EnumSystemFirmwareTables)
//   3. CPU Micro-Architecture & L1/L2/L3 Cache Exact __cpuidex Descriptor
//   4. Full HID Peripheral Fleet (Mouse+Keyboard+Headset+RGB+Gamepad VID/PID/Rev/Usage)
//   5. CoreAudio Active + Unplugged Hardware Endpoint Fossil Tree (IMMDeviceEnumerator)
//   6. Physical Display Dimensions (mm) + EDID Chromaticity / Native Scaling Hash
//   7. Physical RAM KB + Logical/Physical Volume Geometry & NTFS Serials
//   8. Installed Font Count + Locale/Keyboard/Timezone Continuity Fingerprint
//   9. Per-Device Unique Reputation Tokens (every unique / code-capable device tagged for Global Device Ledger)
void CollectDeepIdentityTelemetry(AntiSpooferReport& out,
                                  const AttestationStatus& att,
                                  const std::vector<DeviceNode>& devices);

} // namespace kry
