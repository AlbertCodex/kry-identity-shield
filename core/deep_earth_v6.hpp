#pragma once
#include "../include/kry_protocol.hpp"
#include <vector>

namespace kry {

// Anti-Spoofing 6.0 "Deep-Earth Forensics":
// Collects all 12 exotic pure Ring-3 hardware/OS/object-namespace telemetry vectors
// and evaluates the 5-way Cross-Layer Contradiction Matrix.
void CollectDeepEarthV6Telemetry(AntiSpooferReport& rep);

// Builds expanded 44-d Spoofer DNA v6 vector (32 classic + 12 Deep-Earth & Contradiction channels)
std::vector<float> BuildSpooferDnaVector44(const AntiSpooferReport& rep,
                                           int legacyDrvCount,
                                           bool ntSplit,
                                           bool hiveAnom);

} // namespace kry
