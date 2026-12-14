#pragma once
#include "../include/kry_protocol.hpp"
#include <string>
#include <vector>

namespace kry {

// Deep static PE + entropy + gibberish-filename analyzer for shady/recompiled executables
// (e.g., loaders with randomized names like fgjej439jsdm.exe, packed sections, fresh compile timestamps).
EnvBinaryFinding AnalyzeExecutableDeep(const std::wstring& fullPath,
                                       uint32_t pid,
                                       bool isRunning,
                                       bool signedOk,
                                       const std::vector<std::string>& imports);

// Inspects kernel driver PE timestamp, file version, and known CVE / LOLDrivers signatures
// (catches legacy signed drivers like pstrip64.sys / WinRing0 even when HVCI allows them).
void EnrichDriverPeAndVulnerability(DriverAuditEntry& entry, const std::wstring& fullPath);

} // namespace kry
