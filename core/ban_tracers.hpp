#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace kry {

struct TracerChannelResult {
    std::string channelName;
    std::string path;
    bool        present = false;
    bool        dpapiProtected = false;
    bool        ntfsAds = false;
};

struct BanTracerScanReport {
    std::string sandboxRoot;
    int         totalChannels = 14;
    int         foundCount    = 0;
    int         healedCount   = 0;
    bool        tracerFound   = false;
    std::string recoveredToken;
    std::vector<TracerChannelResult> channels;
};

// Returns default sandbox directory next to the executable (keeps host OS clean during prototype testing).
std::string GetDefaultTracerSandboxDir();

// Plants signed post-ban tracer token across 7 heterogeneous channels (DPAPI blob, NTFS ADS stream, hidden caches).
int PlantAllBanTracers(const std::string& sandboxRoot, const std::string& signedToken);

// Scans all 7 channels; if >= 1 surviving tracer is found, heals (re-seeds) any deleted channels automatically.
BanTracerScanReport ScanAndHealBanTracers(const std::string& sandboxRoot, bool healIfPartialFound = true);

// Cleanly removes all sandbox tracer artifacts (--purge-tracers).
bool PurgeBanTracers(const std::string& sandboxRoot);

} // namespace kry
