#pragma once
#include "../include/kry_protocol.hpp"
#include <vector>

namespace kry {

AttestationStatus CollectPlatformAttestation();
std::vector<DeviceNode> CollectHardwareTopologyGraph();

} // namespace kry
