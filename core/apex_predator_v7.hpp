#pragma once
#include "../include/kry_protocol.hpp"
#include <vector>

namespace kry {

// Anti-Spoofing 7.0 "Apex Predator" (Pure Ring-3, Zero Kernel Driver, Zero Admin):
// 1) Ring-3 Anti-DMA / PCIe FPGA & Cloned-Firmware + FT601 USB3 FIFO Bridge Detector
// 2) Ring-3 Anti-Cloud-PC / RDP / Shadow / Headless Streaming Farm Detector (GATE_EXIT_CLOUD_PC)
// 3) Ring-3 Spoofer-Loader Runtime Paleontology (MuiCache + AppCompat Store + UserAssist ROT-13 + Wipe Contradiction)
void CollectApexPredatorV7Telemetry(AntiSpooferReport& rep,
                                    const AttestationStatus& att,
                                    const std::vector<DeviceNode>& devices);

} // namespace kry
