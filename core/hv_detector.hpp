#pragma once
#include "../include/kry_protocol.hpp"

namespace kry {

// Runs 6-vector user-mode hypervisor & Ring -1 detection:
//  1) CPUID(1) bit 31 + 0x40000000/0x40000001 vendor/interface classification
//  2) NtQuerySystemInformation(SystemCodeIntegrityInformation) DSE/TestSigning/HVCI flags
//  3) Pinned-core RDTSCP -> CPUID(0) -> RDTSCP median VM-exit timing vs baseline
//  4) Cross-core atomic counter race vs CPUID burst (defeats VMCS TSC_OFFSET spoofing)
//  5) 3-clock coherence: RDTSC vs QPC vs KUSER_SHARED_DATA::InterruptTime (0x7FFE0008)
//  6) Page-boundary Read+Execute latency probe (detects naive EPT Execute-Only split hooks)
HypervisorAuditInfo RunHypervisorAudit(bool vbsOrHvciExpected = false);

} // namespace kry
