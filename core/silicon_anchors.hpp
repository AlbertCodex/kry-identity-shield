#pragma once
#include "../include/kry_protocol.hpp"
#include <cstdint>
#include <set>
#include <string>
#include <vector>

namespace kry {

// 1) DrawnApart-style D3D11 Compute Shader GPU Execution-Unit clock skew & hardware timing probe
void MeasureGpuSiliconSkew(AntiSpooferReport& out);

// 2) Cryptographic TPM 2.0 X.509 EKCert issuer & CA verification (detects swtpm / self-signed TPM spoofs)
void VerifyTpmEkCertificate(const uint8_t* certDer, size_t certLen, AntiSpooferReport& out);

// 3) Ghost USB & USBSTOR historical peripheral serials (persists even after peripherals are unplugged)
void CollectGhostUsbHistory(AntiSpooferReport& out);

// 4) Process PEB InMemoryOrderModuleList vs EnumProcessModules & PE header-wipe forensics (defeats SL-AC style spoofs)
void InspectPebAndHeaderIntegrity(AntiSpooferReport& out);

// 5) Physical Monitor DDC/CI I2C capabilities string (dxva2.dll) + DXGI WaitForVBlank quartz crystal frequency
void MeasureDisplayDdcAndVBlank(AntiSpooferReport& out);

// 6) Deep NVMe/Disk EUI-64/NGUID/LBA sector geometry, EFI GPT partition GUID, and monotonic SMART counters
void CollectNvmeDeepGeometry(AntiSpooferReport& out);

// 7) CPU core-to-core atomic cache-line coherency bounce (SMT sibling vs cross-CCX/CCD topology)
void MeasureCpuCacheAndBounceTopology(AntiSpooferReport& out);

// 8) Room Radio & LAN Side-Channel Anchors (Bluetooth BTHPORT paired MACs, WlanGetNetworkBssList, SSDP M-SEARCH)
void CollectRoomRadioAndLanAnchors(AntiSpooferReport& out);

// 9) Cross-Layer Impossible OS Timeline Forensics (InstallDate vs setupapi.dev.log vs EventLog vs SMART hours)
void EvaluateImpossibleTimeline(AntiSpooferReport& out);

// 10) Deep ACPI (FACP/MCFG/TPM2) + PCIe ECAM/Subsys Silhouette & SMBIOS Cross-Conflict
void CollectAcpiAndPcieSilhouette(AntiSpooferReport& out, const AttestationStatus& att, const std::vector<DeviceNode>& devices);

// 11) NTFS USN Journal ID + Physical Partition Sector Offset Geometry (survives IOCTL/VolumeID/GPT-GUID edits)
void CollectStorageUsnAndPartitionForensics(AntiSpooferReport& out);

// 12) LAN L2 ARP Neighbor Graph + IPv6 /64 Prefix Topology (GetIpNetTable2 + GetAdaptersAddresses)
void CollectNetworkTopologyForensics(AntiSpooferReport& out);

// 13) DisplayConfig Physical Output Technology + Exact Target Pixel Clock / Refresh Ratio
void MeasureDisplayConfigTiming(AntiSpooferReport& out);

// 14) 4-Way Registry/Boot (Control\SystemInformation, SystemStartOptions, MountedDevices vs GPT/MBR)
void CollectDeepBootAndMountForensics(AntiSpooferReport& out, const AttestationStatus& att);

// 15) QPC / KUSER_SHARED_DATA InterruptTime / SystemTimePrecise Clock & Crystal Jitter Forensics
void MeasureClockAndTimerJitter(AntiSpooferReport& out);

// 16) Active Loaded Kernel Driver & BYOVD / Spoofer Service Artifact Scanner (EnumDeviceDrivers + Services)
void ScanLiveKernelSpooferTraces(AntiSpooferReport& out);

// 18) Direct ntdll NtOpenKey/NtQueryValueKey vs WinAPI RegQueryValueExW Cross-Check
void VerifyWinApiVsNtDirect(AntiSpooferReport& out);

// 19) Registry Hive & OS Cache Genealogy Forensics (LastWriteTime coherence + Prefetch gated check)
void CollectRegistryAndCacheGenealogy(AntiSpooferReport& out);

// 20) Physical USB Root Hub + Port Location Geometry Topology (survives USB flash/drive swaps)
void CollectPhysicalUsbPortGeometry(AntiSpooferReport& out);

// 21) Under-VPN Physical LAN Leak Detector (never flags clean VPN users; extracts underlying physical Gateway/DNS/MAC)
void ProbeUnderVpnPhysicalLan(AntiSpooferReport& out);

// 22) RawInput Physical HID Mouse Device Count (detects Dual-hDevice KMBox/Arduino/Makcu hardware splitters)
void AuditRawMouseDevices(AntiSpooferReport& out);

// 17) Continuous Real-Time In-Match Differential Snapshot (~1ms per beat, zero slow WMI stalls)
struct RuntimeBaseline {
    std::set<std::string> loadedDrivers;
    std::string           activeMacsHash;
    std::string           regBiosSig;
    int                   usbEnumCount = 0;
    uint64_t              lastQpc      = 0;
    uint64_t              lastSysTime100Ns = 0;
    uint64_t              qpcFreq      = 0;
};

struct RuntimeHeartbeatDiff {
    int    driversAdded    = 0;
    bool   macOrGwChanged  = false;
    bool   regHwChanged    = false;
    int    usbCountDelta   = 0;
    double beatClockRatio  = 1.0;
};

RuntimeBaseline      CaptureRuntimeBaseline();
RuntimeHeartbeatDiff ProbeRuntimeHeartbeatDiff(RuntimeBaseline& baseline);

} // namespace kry
