#pragma once
#include "../include/kry_protocol.hpp"
#include <vector>

namespace kry {

struct SpoofBenchCase {
    std::string         name;
    std::string         vectorDesc;
    AntiSpooferReport   report;
    TrustScoreBreakdown score;
    PolicyDecision      policy;
    bool                caught = false;
};

// Runs real read-only hardware cross-checks across all 10 anti-spoofer vectors:
//  1) TCG 2.0 PCR 1 boot SMBIOS measurement vs live SMBIOS RSMB
//  2) SMBIOS Type 0/1/2/3/11/17 cross-table & serial grammar/entropy
//  3) Vendor Silhouette (ACPI FACP OEMID + PCIe SUBSYS + NIC OUI vs SMBIOS Vendor)
//  4) CPUID vs Registry CentralProcessor
//  5) Storage IOCTL vs WMI Win32_DiskDrive vs WMI MSFT_PhysicalDisk vs SMART/Reliability vs MountedDevices
//  6) NDIS OID_802_3_PERMANENT_ADDRESS vs CURRENT_ADDRESS vs Registry NetworkAddress
//  7) Gateway Router ARP MAC + Neighbor Wi-Fi BSSID count
//  8) Raw 128-byte EDID (panel serial + mfg week/year) + MMDevice Audio + USB topology
//  9) TPM 2.0 EK Anchor + Manufacturer/Firmware + Hardware ReadClock resetCount + GPU VBIOS
// 10) Forensic cleaner checks (EventLog wipe, USN Journal, C:\Windows creation time) & Fuzzy Graph Linking
AntiSpooferReport CollectAntiSpooferReport(
    const AttestationStatus& att,
    const std::vector<DeviceNode>& devices,
    const std::vector<DriverAuditEntry>& drivers,
    const std::vector<EnvBinaryFinding>& diskBins,
    const UserModeShieldInfo& shield);

void EvaluateSpooferConsistency(
    AntiSpooferReport& r,
    const AttestationStatus& att,
    const std::vector<DriverAuditEntry>& drivers,
    const std::vector<EnvBinaryFinding>& diskBins,
    const UserModeShieldInfo& shield);

FuzzyMatchResult EvaluateFuzzyBanLink(
    const AntiSpooferReport& live,
    const AntiSpooferReport& bannedProfile,
    const AttestationStatus& liveAtt,
    const AttestationStatus& bannedAtt);

std::vector<SpoofBenchCase> RunSpooferAdversarialBench(
    const AttestationStatus& liveAtt,
    const std::vector<DeviceNode>& liveDevices,
    const std::vector<DriverAuditEntry>& liveDrivers,
    const AntiSpooferReport& liveSpoofBaseline,
    uint32_t sessionSeed);

} // namespace kry
