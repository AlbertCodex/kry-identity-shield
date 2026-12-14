#pragma once
#include "../include/kry_protocol.hpp"
#include <string>
#include <vector>

namespace kry {

// Verifies Authenticode signature (embedded OR Windows security catalog .cat) and extracts signer CN/Subject.
bool VerifyBinarySignature(const std::wstring& path, std::string& outSignerSubject, bool& outCatalogSigned);

// Computes SHA-256 hex digest of a file.
std::string ComputeFileSha256(const std::wstring& path);

// Inspects PE import directory for sensitive Win32/kernel-bridge APIs.
std::vector<std::string> ExtractPeImports(const std::wstring& path);

// Audits loaded kernel drivers via EnumDeviceDrivers with strict signer + allowlist checks.
std::vector<DriverAuditEntry> AuditLoadedKernelDrivers();

// Audits active usermode processes for signature status and suspicious PE import profiles.
std::vector<EnvBinaryFinding> AuditRunningProcesses();

// Audits topmost/layered/overlay windows across the desktop.
std::vector<OverlayFinding> AuditTopmostOverlays();

// Audits Desktop, Downloads, and Temp folders for suspicious binaries / name-behavior mismatches.
std::vector<EnvBinaryFinding> AuditDesktopAndTempBinaries();

// Deeply inspects a single executable on disk via Authenticode + gibberish name + PE entropy + imports.
EnvBinaryFinding InspectSingleExeFile(const std::wstring& path);

// Counts Windows Prefetch (.pf) entries if accessible.
int CountPrefetchEntries(std::vector<std::string>& sampleNames);

// Audits network adapters (physical vs VPN/tunnel adapters, OUI/MAC sanity) via GetAdaptersAddresses.
NetworkAuditInfo AuditNetworkAdapters();

// Samples live mouse input via RawInput + WH_MOUSE_LL for `seconds` to check injected flags, polling Hz, and micro-jitter.
InputAuditInfo AuditMouseInputWindow(int seconds);

class EventFlightRecorder {
public:
    void Record(const std::string& source, const std::string& severity, const std::string& summary);
    const std::vector<FlightEvent>& Events() const { return events_; }
    MicroSnapshot TriggerPostCheckSnapshot(const std::string& reason,
                                           const std::string& targetModule,
                                           const std::string& targetSha256,
                                           const std::vector<std::string>& importedApis) const;

private:
    std::vector<FlightEvent> events_;
};

} // namespace kry
