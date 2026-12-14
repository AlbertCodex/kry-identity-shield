#pragma once
#include "../include/kry_protocol.hpp"

namespace kry {

// User-First 3.0 Pure Ring-3 X-Ray Suite (Zero Kernel Driver!):
//  1. ETW Anti-Blinding (ntdll!EtwEventWrite/NtTraceEvent prologue) + QueryAllTracesW session audit
//  2. External GPU Compute/3D PID Monitor (PDH GPU Engine -> catches YOLO/TensorRT AI-vision aimbots)
//  3. HID/COM Hardware Bridge Audit (Arduino/CH340/RP2040/KMBox/Makcu USB-Serial descriptors)
//  4. Anti-ROP Return-Address Spoofing Unwinder (RtlVirtualUnwind CALL-site verification)
//  5. 4-Crystal Silicon PUF Triangulation (WASAPI Audio DSP + VBlank PLL + GPU/QPC + CPU TSC)
//  6. OS Paleontology Forensics (WinSAT DataStore XML fossils + setupapi.dev.log chronology)
//  7. 32-Page "Hydra" Silent QueryWorkingSetEx Minefield Probe
void CollectUserFirst30XRay(UserModeShieldInfo& shieldOut,
                            AntiSpooferReport& spoofOut,
                            const AttestationStatus& att);

} // namespace kry
