#pragma once
#include "../include/kry_protocol.hpp"

namespace kry {

// Anti-Spoofing 7.5 "Quantum Bus & Network Physics" (Pure Ring-3, Zero Admin):
// 1) Active DMA Cache-Coherency Snoop Probe (3-burst CLFLUSH+MFENCE+RDTSCP tail ratio)
//    + Untouched Private Page WorkingSet Memory Tripwire (catches external RPM/MmCopyVirtualMemory scrapers)
// 2) Physical Router Silicon Fingerprinting (Gateway ICMP RTT + TTL + MTU + LAN DNS under active VPN),
//    Split-Route VPN/Tunnel MTU Clamping Detector, and JA4-style TCP/IP Transport Stack Fingerprint.
void CollectQuantumBusAndNetPhysicsV75(AntiSpooferReport& rep);

} // namespace kry
