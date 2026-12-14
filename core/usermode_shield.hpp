#pragma once
#include "../include/kry_protocol.hpp"

namespace kry {

// Collects deep user-mode integrity & ambient signals:
//  1) Clean-disk vs in-memory ntdll.dll syscall stub verification (anti-hook)
//  2) ProcessInstrumentationCallback (0x28) anti-direct-syscall test
//  3) Self MEM_PRIVATE executable region scan + thread start/RIP/DR0-DR3 audit
//  4) NtQuerySystemInformation(SystemExtendedHandleInformation) foreign handle audit
//  5) DXGI + Registry EDID monitor / capture-card audit
//  6) Local DNS resolver cache + GetIpNetTable2 ARP/neighbor table audit
UserModeShieldInfo CollectUserModeShield(bool selfTestDirectSyscall);

} // namespace kry
