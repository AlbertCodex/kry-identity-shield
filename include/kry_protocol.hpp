#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace kry {

enum class TrustTier : int {
    Green  = 0,
    Yellow = 1,
    Orange = 2,
    Red    = 3
};

enum class EnforcementAction : int {
    Allow               = 0,
    AllowWithQuarantine = 1,
    PreLaunchGate       = 2,
    SilentGaslight      = 3,
    MidMatchKick        = 4,
    DelayedBanWave      = 5,
    ImmediateBan        = 6
};

struct FirmwareAuditInfo {
    bool        smbiosReadable     = false;
    bool        smbiosClean        = true;
    std::string sysVendor;
    std::string sysProduct;
    std::string sysSerial;
    std::string sysUuid;
    std::string boardVendor;
    std::string boardProduct;
    std::string boardSerial;
    std::vector<std::string> smbiosAnomalies;

    bool        acpiIommuTableFound = false; // IVRS (AMD-Vi) or DMAR (Intel VT-d)
    std::string acpiIommuSig;
    std::string acpiIommuOem;
    bool        acpiTpm2TableFound  = false;
    int         acpiTableCount      = 0;

    uint32_t    tcgEventsParsed     = 0;
    uint32_t    tcgPcr4BootApps     = 0;
    uint32_t    tcgPcr7SecureBoot   = 0;

    double      l1Cycles            = 0.0;
    double      l2Cycles            = 0.0;
    double      l3Cycles            = 0.0;
    double      dramCycles          = 0.0;
    bool        latencyBareMetalOk  = true;
};

struct HypervisorAuditInfo {
    bool        cpuidHvBitSet            = false;
    std::string hvVendor;
    std::string hvInterface;
    bool        isMicrosoftHv            = false;
    bool        rogueHvVendorDetected    = false;
    bool        codeIntegrityHealthy     = true;
    uint32_t    codeIntegrityFlags       = 0;

    double      baselineRdtscCycles      = 0.0;
    double      cpuidVmExitCycles        = 0.0;
    bool        cpuidTimingAnomalous     = false;

    double      crossCoreTscSpoofRatio   = 1.0;
    bool        tscSpoofDesyncDetected   = false;

    double      threeClockDriftPct       = 0.0;
    bool        threeClockCoherent       = true;

    double      eptPageBoundaryCycles    = 0.0;
    bool        eptSplitSuspected        = false;

    int         hvRiskScore              = 0;
    bool        rogueHypervisorSuspected = false;
    std::vector<std::string> findings;
};

struct AttestationStatus {
    bool     tpmPresent         = false;
    bool     tpmReady           = false;
    uint32_t tpmSpecMajor       = 0;
    bool     tcg2LogReadable    = false;
    uint32_t tcgLogBytes        = 0;
    bool     tcg12DowngradeSeen = false;

    bool     uefiMode           = false;
    bool     secureBootOn       = false;
    uint32_t vbsStatus          = 0;
    bool     hvciRunning        = false;
    bool     iommuDmaProt       = false;

    bool     crossClockOk       = true;
    double   tscQpcDriftPct     = 0.0;
    uint64_t bootTimeSec        = 0;

    FirmwareAuditInfo   fw;
    HypervisorAuditInfo hv;
};

struct DeviceNode {
    std::string category;
    std::string name;
    std::string hardwareId;
    std::string driverName;
    std::string pnpStatus;
    bool        codeCapable      = false;
    bool        anomalous        = false;
    std::string anomalyReason;
    int         deviceTrustScore = 100;
    std::string trustReason;
};

struct DriverAuditEntry {
    std::string name;
    std::string path;
    std::string sha256;
    std::string signerSubject;
    bool        signedMicrosoftOrVendor = false;
    bool        inStrictAllowlist       = false;
    bool        flaggedLegacyByovd      = false;
    uint32_t    peTimestamp             = 0;
    std::string fileVersion;
    bool        ancientOrCveVulnerable  = false;
    std::string vulnerabilityReason;
};

struct OverlayFinding {
    uint32_t    pid = 0;
    uint64_t    hwnd = 0;
    std::string processName;
    std::string windowClass;
    std::string windowTitle;
    uint32_t    exStyle = 0;
    bool        signedBinary = false;
    bool        suspicious   = false;
    std::string reason;
};

struct EnvBinaryFinding {
    std::string fileName;
    std::string fullPath;
    uint32_t    pid = 0;
    bool        isRunningProcess = false;
    bool        signedBinary = false;
    bool        nameBehaviorMismatch = false;
    int         anomalyScore = 0;          // 0..100 heuristic risk (NEVER auto-bans alone)
    double      filenameEntropy = 0.0;
    double      maxSectionEntropy = 0.0;
    bool        gibberishName = false;
    bool        freshBuildStamp = false;
    bool        packedOrCrypted = false;
    bool        missingVersionMeta = false;
    std::vector<std::string> exeFlags;
    std::vector<std::string> suspiciousImports;
};

struct NetworkAuditInfo {
    int         physicalAdapters  = 0;
    int         vpnTunnelAdapters = 0;
    bool        activeVpnDetected = false;
    bool        macAnomaly        = false;
    std::string primaryAdapter;
    std::string primaryMac;
    int         ipReputationScore = 100;
    std::string remoteIp          = "127.0.0.1";
    std::string subnet24          = "127.0.0.0/24";
    bool        datacenterOrProxy = false;
    int         subnetPriorBans   = 0;
    std::vector<std::string> notes;
};

struct InputAuditInfo {
    bool   sampled            = false;
    int    rawEventCount      = 0;
    int    injectedEventCount = 0;
    double estPollingHz       = 0.0;
    double microJitterStdDev  = 0.0;
    bool   inputClean         = true;
};

struct FlightEvent {
    uint64_t    timestampMs = 0;
    std::string source;
    std::string severity;
    std::string summary;
};

struct MicroSnapshot {
    bool        triggered = false;
    uint64_t    triggerTimestampMs = 0;
    std::string triggerReason;
    std::string targetModule;
    std::string targetSha256;
    std::vector<std::string> importedApis;
    std::vector<FlightEvent> trail60s;
};

enum class AggressivenessLevel : int {
    Relaxed     = 0,
    Balanced    = 1,
    Competitive = 2,
    Hardcore    = 3
};

inline const char* AggressivenessName(AggressivenessLevel lvl) {
    switch (lvl) {
        case AggressivenessLevel::Relaxed:     return "RELAXED";
        case AggressivenessLevel::Balanced:    return "BALANCED";
        case AggressivenessLevel::Competitive: return "COMPETITIVE";
        case AggressivenessLevel::Hardcore:    return "HARDCORE";
    }
    return "COMPETITIVE";
}

struct AggressivenessPolicy {
    AggressivenessLevel level = AggressivenessLevel::Competitive;
    int  minTrustAllowRanked       = 82;
    int  minTrustQuarantine        = 60;
    int  minTrustGateRemediation   = 45;
    int  worstCategoryDragPct      = 55;   // Asymmetric pull: low scores carry heavy weight!
    int  minDeviceTrustRequired    = 70;   // Any code-capable device below this triggers disable/update gate
    bool requireCleanLegacyDrivers = true; // Flag pre-2016 / CVE Ring-0 .sys even when HVCI is ON
    bool requireNoRandomExeLoaders = true; // Flag fgjej439jsdm.exe-style binaries for remediation
    bool requireStrictNetwork      = false;
    bool banOnlyOn100PctProof      = true; // NEVER ban on heuristics alone!
};

struct TrustScoreBreakdown {
    int  hardwareScore    = 100;
    int  platformScore    = 100;
    int  kernelScore      = 100;
    int  environmentScore = 100;
    int  networkScore     = 100;
    int  gameTrapScore    = 100;

    // Normalized 5-axis Anti-Cheat 2.0 categories (low scores weigh heaviest!)
    int  behaviorScore        = 100;
    int  telemetryScore       = 100;
    int  hwidScore            = 100;
    int  networkCategoryScore = 100;
    int  deviceWorstScore     = 100;
    int  lowestCategoryScore  = 100;
    std::string lowestCategoryName = "ALL";

    bool has100PctProof       = false;
    std::string proofDescription;

    int  totalScore       = 100;
    TrustTier tier        = TrustTier::Green;
};

enum class EscalationTier : int {
    Tier1_UserModeOnly  = 1,
    Tier2_Ring0OnDemand = 2,
    Tier3_BootStartELAM = 3
};

inline const char* EscalationName(EscalationTier t) {
    switch (t) {
        case EscalationTier::Tier1_UserModeOnly:  return "TIER-1 (Pure User-Mode / No Driver)";
        case EscalationTier::Tier2_Ring0OnDemand: return "TIER-2 (Ring-0 On-Demand + Custom VM)";
        case EscalationTier::Tier3_BootStartELAM: return "TIER-3 (Ring-0 Boot-Start / ELAM + Reboot)";
    }
    return "UNKNOWN";
}

struct UserModeShieldInfo {
    bool     ntdllChecked          = false;
    bool     ntdllClean            = true;
    int      ntdllStubsVerified    = 0;
    std::vector<std::string> ntdllHookedApis;

    bool     icSupported           = false;
    long long icStatus             = 0;
    uint64_t icSyscallTotal        = 0;
    uint64_t icDirectSyscallCaught = 0;
    uint64_t icLastRogueRip        = 0;

    int      privateExecRegions    = 0;
    int      threadCount           = 0;
    int      suspiciousThreads     = 0;
    int      hwbpThreads           = 0;
    std::vector<std::string> threadNotes;

    int      foreignHandleCount    = 0;
    int      suspiciousHandleCount = 0;
    std::vector<std::string> foreignHolders;

    int      monitorCount          = 0;
    bool     captureCardDetected   = false;
    std::vector<std::string> monitors;

    int      dnsCacheCount         = 0;
    std::vector<std::string> dnsFlaggedDomains;

    int      arpNeighborCount      = 0;
    bool     arpSpoofSuspected     = false;

    // User-First 3.0 Deep Real-Time Ring-3 X-Ray (Zero Kernel Driver!)
    bool     etwEventWriteIntact   = true;
    int      etwActiveSessions     = 0;
    bool     etwBlindingDetected   = false;
    int      externalGpuComputeSuspects = 0;
    double   maxExternalGpuUtilPct = 0.0;
    std::string topExternalGpuProc;
    int      hidComBridgeDevices   = 0;
    std::string hidComBridgeNotes;
    int      ropReturnSpoofViolations = 0;
    int      hydraMinePagesArmed   = 0;
    int      hydraMinePagesTripped = 0;
    std::vector<std::string> arpNotes;
};

struct StorageChannelIdentity {
    std::string drivePath;
    std::string ioctlVendor;
    std::string ioctlProduct;
    std::string ioctlFwRevision;
    std::string ioctlSerial;
    std::string wmiSerial;
    std::string msftUniqueId;
    std::string msftSerial;
    std::string regScsiIdentifier;
    std::string gptDiskGuid;
    uint64_t    powerOnHours     = 0;
    uint64_t    powerCycles      = 0;
    uint64_t    wearPct          = 0;
    bool        smartReadable    = false;
    bool        serialMismatch   = false;
    bool        syntheticPattern = false;
};

struct NicChannelIdentity {
    std::string description;
    std::string adapterGuid;
    std::string currentMac;
    std::string permanentMac;
    std::string regNetworkAddressOverride;
    bool        ndisQueried      = false;
    bool        macSpoofDetected = false;
};

struct EdidMonitorAnchor {
    std::string modelName;
    uint32_t    panelSerial32 = 0;
    int         mfgWeek       = 0;
    int         mfgYear       = 0;
    std::string rawEdidSha256;
};

struct FuzzyMatchResult {
    int  similarityScore = 0; // 0..100 weighted overlap
    bool linkedToBan     = false;
    std::vector<std::string> matchedAnchors;
};

struct AntiSpooferReport {
    bool        smbiosMatchesReg = true;
    bool        smbiosMatchesWmi = true;
    bool        smbiosGrammarOk  = true;
    std::string wmiSysUuid;
    std::string wmiBoardSerial;
    std::string regBiosVendor;
    std::string regBiosProduct;
    std::string biosType0Info;
    std::string chassisType3Serial;
    int         oemType11Count   = 0;

    uint32_t    tcgPcr1Events    = 0;
    std::string tcgPcr1BootHash;
    bool        pcr1MatchesLiveSmbios = true;

    std::string acpiFacpOemId;
    std::string pciBoardSubsysVendor;
    std::string nicOuiVendor;
    bool        vendorSilhouetteClean = true;

    int         dimmCount        = 0;
    std::vector<std::string> dimmSerials;
    std::string cpuidBrand;
    uint32_t    cpuidLeaf1Sig    = 0;
    std::string regCpuName;
    bool        cpuCrossMatch    = true;

    uint32_t    cVolumeSerial    = 0;
    std::string mountedDevicesCHex;
    std::vector<StorageChannelIdentity> drives;
    bool        storageCrossMismatch = false;

    std::vector<NicChannelIdentity> nics;
    bool        nicMacSpoofed    = false;

    std::string gatewayIp;
    std::string gatewayMac;
    int         wifiBssidCount   = 0;

    std::vector<EdidMonitorAnchor> edidAnchors;
    int         audioEndpointCount = 0;
    std::string audioTopologyHash;
    int         usbSerialDeviceCount = 0;
    std::string usbTopologyHash;
    int         ghostUsbHistoryCount = 0;
    std::string ghostUsbHistoryHash;

    bool        tpmEkReadable    = false;
    std::string tpmEkAnchorSha256;
    bool        tpmEkCertValid   = false;
    bool        tpmEkCertCaPinned = false;
    std::string tpmEkCertIssuer;
    std::string tpmEkCertThumbprint;
    bool        tpmEmulationSuspected = false;
    std::string tpmManufacturer;
    std::string tpmFirmwareVer;
    bool        tpmClockReadable = false;
    uint32_t    tpmResetCount    = 0;
    uint32_t    tpmRestartCount  = 0;

    std::string gpuDxgiName;
    uint32_t    gpuSubSysId      = 0;
    std::string gpuAnchorHex;
    std::string gpuVbiosString;
    bool        gpuSkewMeasured  = false;
    uint64_t    gpuClockFreqHz   = 0;
    std::string gpuEuSkewHash;
    bool        gpuSoftwareEmulated = false;

    int         pebUnlinkedModules = 0;
    int         erasedPeHeaders    = 0;

    int         ddcMonitorCount    = 0;
    std::string ddcCapsHash;
    double      vblankMeasuredHz   = 0.0;
    std::string vblankQuartzSig;

    std::string nvmeGeomHash;
    std::string efiPartGuid;
    uint64_t    maxSmartHours      = 0;
    uint64_t    maxSmartCycles     = 0;

    uint32_t    cpuCoreCount       = 0;
    double      cpuSmtNs           = 0.0;
    double      cpuCrossCcdNs      = 0.0;
    std::string cpuTopologyHash;

    int         btPairedCount      = 0;
    std::string btDeviceHash;
    std::string wlanBssidAnchorHash;
    int         lanSsdpCount       = 0;
    std::string lanSsdpHash;

    uint64_t    setupApiFirstEpoch = 0;
    bool        timelineAnomaly    = false;
    std::string timelineNote;

    std::string acpiMcfgOemId;
    std::string acpiSilhouetteHash;
    bool        acpiCrossConflict  = false;
    std::string storageUsnLayoutHash;
    int         lanArpCount        = 0;
    std::string lanArpGraphHash;
    std::string ipv6PrefixHash;
    std::string displayConfigHash;

    std::string ctrlSysInfoVendor;
    std::string ctrlSysInfoProduct;
    bool        ctrlSysInfoSplit    = false;
    bool        bootTestSigningOn   = false;
    bool        bootNoIntegrity     = false;
    bool        mountedDevicesMismatch = false;
    bool        smbiosLowEntropy    = false;
    bool        nicLaaPermSpoofed   = false;
    uint64_t    qpcFreqHz           = 0;
    double      timerJitterRatio    = 1.0;
    std::string tscCrystalHash;
    int         kernelSpoofTraceCount = 0;

    // 7-layer zero-FP anti-spoof extensions
    bool        ntApiSplitDetected    = false;
    bool        selfDrxBpDetected     = false;
    bool        selfInstrCallback     = false;
    bool        hiveGenealogyAnomaly  = false;
    std::string hiveGenealogyNote;
    std::string tpmPcr02FirmwareHash;
    std::string tpmPcr7SecBootHash;
    int         usbPortNodeCount      = 0;
    std::string usbPortGeometryHash;
    std::string gpuMultiCurveHash;
    double      gpuQpcPpmDrift        = 0.0;
    int         rawMouseDeviceCount   = 0;
    bool        vpnTunnelActive       = false;
    std::string physicalLanTruthHash;

    // User-First 3.0: 4-Crystal Silicon PUF + OS Paleontology Forensics
    bool        audioDspMeasured      = false;
    double      audioDspQpcPpm        = 0.0;
    double      vblankQpcPpm          = 0.0;
    double      tscQpcPpm             = 0.0;
    std::string siliconPuf4CrystalHash;
    int         winsatXmlCount        = 0;
    std::string winsatGpuFossil;
    std::string winsatDiskFossil;
    bool        winsatHardwareConflict= false;
    bool        winsatCleanerWipe     = false;
    uint64_t    setupApiLogBytes      = 0;
    int         setupApiSessionCount  = 0;
    bool        setupApiWiped         = false;
    std::string osBirthFossilHash;

    // Anti-Spoofing 4.0: Deep Global Identity & Per-Device Reputation Anchors
    int         pcieSlotCount         = 0;
    std::string pcieTopoHash;
    int         acpiDirTableCount     = 0;
    uint32_t    acpiDirTotalBytes     = 0;
    std::string acpiTableDirHash;
    std::string cpuMicroArchHash;
    int         hidFleetCount         = 0;
    std::string hidFleetHash;
    int         audioHwEndpointCount  = 0;
    std::string audioHardwareHash;
    std::string displayPhysicalHash;
    uint64_t    installedRamMb        = 0;
    uint64_t    totalLogicalDiskGb    = 0;
    std::string volumeLayoutHash;
    int         installedFontCount    = 0;
    std::string osLocaleFontHash;
    std::vector<std::string> uniqueDeviceLedgerTokens; // "CLASS:CODE_CAP:HASH12" for Global Device Ledger

    // Anti-Spoofing 5.0: Deep Silicon Physics v2 + Ring-3 Memory Forensics + Active Challenge + Bio24
    double      dramL1Ns              = 0.0;
    double      dramL3MissNs          = 0.0;
    double      dramRowMissNs         = 0.0;
    double      dramRowRatio          = 0.0;
    std::string dramSiliconHash;
    double      nvme4kP50Us           = 0.0;
    double      nvme4kP99Us           = 0.0;
    std::string nvmeCurveHash;
    double      gpuBoostRampRatio     = 1.0;
    int         moduleStompDllsChecked= 0;
    int         moduleStompTampered   = 0;
    std::string moduleStompDetails;
    int         sleepObfSuspects      = 0;
    std::string tpmQuotePcrDigest;
    std::string tpmQuoteSigHex;
    double      bioMotorStability     = 0.85; // 0..1: low for brand-new PC learners -> Zero-FP damping!
    std::vector<float> bioMotorVec24;         // 24-d motor biometrics (mouse curvature + dwell/flight rhythm)

    // Anti-Spoofing 6.0: Deep-Earth Forensics (12 Exotic Ring-3 Vectors + 5-Way Contradiction Matrix)
    double      gpuVfRampRatio        = 1.0;
    uint64_t    gpuDedicatedVramMb    = 0;
    std::string gpuVfSiliconHash;
    int         cpuHybridClassCount   = 1;
    double      cpuInstrMixRatio      = 1.0;
    std::string cpuHybridSiliconHash;
    int         audioJackCount        = 0;
    int         audioNotPresentCount  = 0;
    std::string audioDeepJackHash;
    int         gfxConfigMonitorCount = 0;
    std::string gfxConfigHash;
    int         mmDevicesHistCount    = 0;
    std::string mmDevicesFossilHash;
    int         homeEcoDeviceCount    = 0;
    std::string homeEcosystemHash;
    int         uefiBootEntryCount    = 0;
    std::string uefiBootDbxHash;
    bool        uefiBootAnomaly       = false;
    int         rootCaCount           = 0;
    int         ngcContainerCount     = 0;
    std::string certNgcHash;
    uint32_t    powerCapsMask         = 0;
    int         powerSchemeCount      = 0;
    std::string powerAcpiWakeHash;
    int         ntGlobalPhysDrives    = 0;
    int         ntDeviceSuspCount     = 0;
    std::string ntObjectNamespaceHash;
    int         nicIfLuidCount        = 0;
    std::string dhcpLeaseHash;
    // 5-Way Cross-Layer Contradiction Matrix (100% deterministic spoofer invariants!)
    bool        edidVsGfxConfigSplit       = false; // Enum\DISPLAY != GraphicsDrivers\Configuration
    bool        spoofWithoutReinstallSplit = false; // New SMBIOS/Disk/MAC vs old GfxConfig/MMDevices/HomeEco
    bool        ftpmResetVsNgcFossilsSplit = false; // Fresh fTPM reset vs old NGC/WinSAT/MMDevices
    bool        ntObjVsWmiDiskSplit        = false; // \GLOBAL?? PhysicalDrive count != WMI/IOCTL or rogue \Device
    bool        ndisMacVsLuidDhcpSplit     = false; // Spoofed MAC vs unchanged IfLuid/DHCP lease
    int         contradictionCount         = 0;
    std::string contradictionSummary;

    // Anti-Spoofing 6.5: Dedicated Guest VM Classifier + "Scorched-OS" Tier-0 Persistence Layer
    bool        isGuestVm                  = false; // True ONLY for actual Guest VMs (NEVER for Win11 VBS/WSL2 bare-metal host!)
    bool        isHostVbsRootPartition     = false; // Explicit Zero-FP marker for bare-metal Win11 VBS/HVCI/WSL2 host
    int         guestVmConfidence          = 0;     // 0..100
    std::string guestVmType                = "BARE_METAL"; // BARE_METAL | HOST_VBS_ROOT | VMWARE | VIRTUALBOX | QEMU_KVM | HYPERV_GUEST | PARALLELS | XEN | CLOUD_VPS | STEALTH_KVM_PASSTHROUGH
    std::string guestVmEvidence            = "NONE";

    // Read-Only Immutable OS-Birth DNA (5 independent salted-on-wire anchors -> forces full Windows reinstall!)
    std::string osMachineSidAnchor;        // Hash of Machine Account SID prefix S-1-5-21-D1-D2-D3 (survives new Windows user accounts!)
    std::string osDirBirth100nsAnchor;     // Hash of 100ns FILETIME creation stamps of Windows/System32/ProgramData/Users/drivers/INF
    std::string osGuidCoreAnchor;          // Hash of MachineGuid + HwProfileGuid (often targeted by cleaners)
    std::string osGuidDeepAnchor;          // Hash of SQMClient\MachineId + SusClientId + InstallTime + C:\ VolumeGuid + LastConfig
    std::string osCbsWmiBirthAnchor;       // Hash of OBJECTS.DATA + WinSxS + catroot2 + SoftwareDistribution 100ns birth stamps
    std::string osProfileBirthAnchor;      // Hash of MachineKeys 100ns birth + ProfileList oldest SID birth
    int         osBirthAnchorsCollected    = 0;
    int         osUserProfileCount         = 0;
    bool        osPartialCleanerDetected   = false; // Cleaner mutated MachineGuid or wiped WMI/Update while MachineSID/Windows birth stayed old
    std::string osCleanerEvidence          = "NONE";

    // Anti-Spoofing 7.0 "Apex Predator": Ring-3 Anti-DMA/FPGA + Anti-CloudPC/Remote + Spoofer-Loader Paleontology
    int         dmaRiskScore               = 0;     // 0..100 (FPGA PCIe Vendor, FT601 USB3 FIFO, Yellow-Bang cloned PCIe)
    bool        dmaHardwareSuspected       = false;
    int         yellowBangPcieCount        = 0;
    int         usbSerialBridgeCount       = 0;
    std::string dmaEvidence                = "NONE";

    bool        isCloudOrRemotePc          = false; // Active RDP / Cloud vGPU / Shadow / Headless Parsec-Sunshine farm
    int         cloudPcConfidence          = 0;     // 0..100
    std::string cloudPcType                = "LOCAL_CONSOLE"; // LOCAL_CONSOLE | RDP_REMOTE | CLOUD_VGPU | SHADOW_PC | HEADLESS_STREAM_FARM
    std::string cloudPcEvidence            = "NONE";

    int         loaderPaleoScore           = 0;     // 0..100 (Deleted kdmapper/spoofer/amidewin/tmac ghosts in MuiCache/AppCompat/UserAssist)
    int         paleoTotalEntries          = 0;     // Combined entries across MuiCache + CompatStore + UserAssist
    bool        paleoHistoryWiped          = false; // All 3 Windows execution caches wiped to 0 on an aged OS!
    std::string loaderPaleoEvidence        = "NONE";

    // Anti-Spoofing 7.5 "Quantum Bus & Network Physics":
    // 1) Active DMA Cache-Line Snoop (CLFLUSH+RDTSCP) + Untouched Private Page Memory Tripwire
    double      clflushP50Cycles           = 0.0;
    double      clflushP99Cycles           = 0.0;
    double      dmaBusJitterRatio          = 1.0;   // p99 / p50 tail ratio
    int         memTripwirePagesArmed      = 0;
    int         memTripwirePagesTripped    = 0;     // Untouched MEM_COMMIT pages faulted into RAM by external reader!
    bool        dmaBusSnoopSuspected       = false;
    std::string busPhysicsHash;
    // 2) Network Physics: Router Silicon (Gateway ICMP RTT + TTL), Tunnel MTU Clamping, Split-Route VPN, JA4 Transport
    uint32_t    routerIcmpRttMs            = 0;
    uint32_t    routerIcmpTtl              = 0;
    uint32_t    primaryInterfaceMtu        = 1500;
    uint32_t    lowestActiveTunnelMtu      = 1500;
    bool        vpnSplitRouteDetected      = false; // 0.0.0.0/1 + 128.0.0.0/1 or low-MTU tunnel override
    std::string routerSiliconHash;                  // Under-VPN physical router silhouette (Gateway MAC + TTL + LAN DNS + Subnet)
    std::string ja4TransportHash;                   // TCP/IP stack + Winsock MSS/Buf transport fingerprint
    std::string netPhysicsSummary          = "NATIVE_LAN";

    // Anti-Spoofing 8.0 "Dual-Passport (KRYM <-> KRYH)": Zero-PII 64-d Human Behavioral DNA
    std::vector<float> humanBehavVec64;             // 6-modality zero-PII biomechanical & ergonomic vector (0..1)
    double      humanMotorMaturity         = 0.85;  // 0..1 (low for brand-new PC learners -> Zero-FP damping!)
    double      humanMicroTremorNat        = 0.78;  // Physiological 8-12Hz micro-tremor naturalness (0 = bot/macro)
    int         humanErgoMouseSpeed        = 10;    // SPI_GETMOUSESPEED (1..20)
    int         humanErgoDpi               = 96;    // System UI DPI scaling
    int         humanErgoKbdLayouts        = 1;     // Installed keyboard layout count
    std::string humanBehavDigest;                   // Local privacy-safe digest of 64-d behavioral DNA

    // Anti-Spoofing 9.0 "Joint Identity Fabric": WM_INPUT Raw Kinematics + HID Crystal Sync + Self-Bifurcation
    bool        rawInputWindowActive       = false;
    int         rawMousePacketsCaptured    = 0;
    int         rawKeyTimingEventsCaptured = 0;     // Zero-content timing count ONLY (NEVER key characters!)
    int         rawMouseUniqueHandles      = 0;     // >1 active mouse hDevice simultaneously -> KMBox/DMA dual-inject!
    double      hidPollingHz               = 0.0;   // Measured USB mouse polling rate via QPC
    double      hidCrystalPpm              = 0.0;   // Physical USB polling crystal drift vs QPC
    bool        hidDualInjectionSuspected  = false; // Dual hDevice or dual-phase USB crystal mismatch
    double      tremor8To12HzRatio         = 0.78;  // Real DFT power ratio in physiological 8-12Hz wrist band
    std::vector<float> combatBehavVec64;            // Second sliding window for Self-Kinematic Bifurcation!
    std::string hidCrystalSyncHash;                 // Joint HID-to-Silicon sync digest (bridges KRYM <-> KRYH!)

    // Anti-Spoofing 11.0 "Silicon Abyss & OS Archaeology" (Pure Ring-3, Zero Admin, 12 New Bare-Metal & OS Vectors!)
    // Stratum 0: Bare-Metal Silicon Physics (Unspoofable by Driver/UEFI!)
    bool        v11GpuComputeActive        = false; // True when real D3D11 HLSL Compute Shader PUF executed on GPU
    double      v11GpuAluBankRatio         = 0.0;   // Scale-invariant GPU ALU-vs-SharedBank timing ratio
    double      v11GpuStrideRatio          = 0.0;   // Scale-invariant GPU MemStride-vs-ALU timing ratio
    uint64_t    v11GpuTimestampFreqHz      = 0;     // Physical GPU timestamp clock frequency (Hz)
    std::string v11GpuComputePufHash;               // Salted/quantized D3D11 GPU Silicon PUF hash

    double      v11CoreSmtPingNs           = 0.0;   // Pinned Core 0 <-> 1 atomic cache-line bounce (ns)
    double      v11CoreFarPingNs           = 0.0;   // Pinned Core 0 <-> MaxCore interconnect bounce (ns)
    std::string v11CpuMicrocodeArchHash;            // Extended CPUID (0x04/0x0D/0x15/0x80000008) + BIOS Microcode Update Revision
    std::string v11CoreMatrixHash;                  // Quantized core-to-core interconnect ratio hash

    // Stratum 1: Firmware, TPM2 Caps, Display Colorimetry & Bluetooth Radio
    std::string v11SmbiosStructHash;                // Non-serial SMBIOS Types 0/4/7/8/9/17/19/32/41 structural invariant hash!
    std::string v11AcpiFirmwareHash;                // Raw ACPI FACP/APIC/MCFG/HPET/BGRT/FPDT/DMAR/IVRS/TPM2/SSDT OEM+Rev+Len hash
    bool        v11AcpiHasTpm2Table        = false; // Raw ACPI 'TPM2' firmware table present
    int         v11AcpiSsdtCount           = 0;
    std::string v11TpmCapVendorStr;                 // Raw TBS TPM2_GetCapability vendor string (AMD/INTC/IFX/NTC)
    std::string v11TpmCapFwVer;                     // Raw TBS TPM2_GetCapability exact firmware version
    std::string v11TpmCapHash;                      // Full TPM2_GetCapability fixed properties digest
    std::string v11DisplayColorimetryHash;          // DXGI_OUTPUT_DESC1 factory panel primaries + QueryDisplayConfig rational refresh
    std::string v11BluetoothRadioHash;              // Physical Bluetooth Local Radio BTH_ADDR + LMP subversion (unspoofed!)
    bool        v11BluetoothPresent        = false;

    // Stratum 2: Bus Topology, PCIe SUBSYS+LocationPath+FirstInstallDate & Multi-Drive Storage Geometry
    std::string v11PcieSubsysLocHash;               // Exact PCIe VEN:DEV:SUBSYS:REV@LocationPath + USB ContainerID tree
    int         v11PcieSubsysCount         = 0;
    int         v11UsbContainerCount       = 0;
    uint64_t    v11MedianPcieBirthEpoch    = 0;     // Median 100ns FirstInstallDate of motherboard PCIe devices
    int         v11DeviceBirthSkewDays     = 0;     // Max temporal skew between motherboard PCIe birth and NIC/Storage
    std::string v11MultiDriveGeomHash;              // All fixed drives (C:/D:/E:) capacity + FS + serial + SSD FW/Alignment
    int         v11FixedDriveCount         = 0;

    // Stratum 3: Deep Un-Cleanable OS Archaeology
    std::string v11Dhcpv6DuidHash;                  // RFC 8415 Dhcpv6DUID (DUID-LLT: OOBE second + original factory MAC!)
    uint64_t    v11Dhcpv6DuidEpochSec      = 0;     // Exact Windows OOBE install second extracted from DUID-LLT!
    bool        v11Dhcpv6DuidMacMatchLive  = false; // True when DUID embedded factory MAC matches a live physical NIC
    std::string v11NetGraveyardHash;                // Historical Tcpip + NetBT interface GUID graveyard hash
    int         v11NetGraveyardCount       = 0;
    std::string v11DriverStoreFossilHash;           // DriverStore\FileRepository geological stratum hash
    int         v11DriverStorePkgCount     = 0;
    std::string v11CbsServicingHash;                // servicing\Packages + System32\Tasks + UBR/BuildLabEx timeline hash
    int         v11CbsPkgCount             = 0;

    // Stratum 4: 7 New Deterministic Cross-Layer Contradictions (v11.0)
    bool        v11ContraDhcpv6MacSpoof    = false;
    bool        v11ContraDeviceBirthSkew   = false;
    bool        v11ContraAcpiSmbiosMut     = false;
    bool        v11ContraTpmCapAcpiSplit   = false;
    bool        v11ContraStorageGeomLock   = false;
    bool        v11ContraOs7WayChrono      = false;
    bool        v11ContraDisplayColorClone = false;
    int         v11ContradictionCount      = 0;
    std::string v11ContradictionSummary    = "NONE";

    // Anti-Spoofing 12.0 "Hardware Atlas & Titan V12" (Ring-3 API Anti-Hook + OEM Quirk Graph + SSD Grammar + 96-d Titan ML)
    int         v12ApisChecked             = 0;     // Critical HWID Win32/NT APIs compared against clean on-disk System32 PE
    int         v12ApisInlineHooked        = 0;     // >0 = deterministic user-mode MinHook/Detours spoofer detected!
    std::string v12HookedApiNames          = "NONE";
    std::string v12DetectedBoardOem        = "UNKNOWN"; // Real PCIe SUBSYS motherboard OEM (Gigabyte/ASUS/MSI/ASRock/Dell/HP/Lenovo)
    bool        v12OemQuirkBenign          = false; // True for legitimate consumer board SMBIOS quirks ("Default string" on Gigabyte/MSI/ASRock)
    bool        v12OemVendorConflict       = false; // PCIe SUBSYS OEM contradicts SMBIOS vendor (AMIDEWIN/EFI flash!)
    bool        v12Tier1OemBlankDmi        = false; // Dell/HP/Lenovo board with wiped "Default string"/"To be filled by O.E.M."
    int         v12StorageGrammarViolations= 0;     // SSD serials violating manufacturer length/charset/entropy grammar
    std::string v12StorageGrammarDetails   = "CLEAN";
    bool        v12NicOuiMismatch          = false; // Physical PCIe NIC MAC OUI contradicts factory vendor / LAA spoof
    int         v12ContradictionCount      = 0;
    std::string v12ContradictionSummary    = "NONE";

    std::string machineGuid;
    std::string hwProfileGuid;
    uint64_t    osInstallEpochSec = 0;
    uint64_t    machineGuidWriteEpochSec = 0;
    uint64_t    windowsDirCreationEpochSec = 0;
    uint32_t    systemEventLogRecords = 0;
    bool        usnQueried       = false;
    uint64_t    usnJournalId     = 0;
    bool        cleanerWipeSuspected = false;

    FuzzyMatchResult fuzzyBanCheck;

    std::vector<std::string> spooferArtifacts;
    std::vector<std::string> mismatchReasons;
    bool        spooferDetected  = false;
    std::string compositeHardwareGraphHash;
};

struct PolicyDecision {
    TrustTier         tier = TrustTier::Green;
    EnforcementAction action = EnforcementAction::Allow;
    EscalationTier    requiredTier = EscalationTier::Tier1_UserModeOnly;
    bool requireTpmQuote      = false;
    bool requireSecureBoot    = false;
    bool requireHvci          = false;
    bool requireIommu         = false;
    bool requireStrictAllow   = false;
    bool lockRanked           = false;
    bool quarantineLobby      = false;
    bool shadowGaslight       = false;
    std::vector<std::string> gateMessages;
    std::vector<std::string> remediationActions; // Actionable disable/unload/update directives when trust is low without 100% proof
    bool                     canPlayAfterRemediation = true;
    std::vector<std::string> reasons;
};

inline const char* TierName(TrustTier t) {
    switch (t) {
        case TrustTier::Green:  return "GREEN (High Trust)";
        case TrustTier::Yellow: return "YELLOW (Elevated Scrutiny)";
        case TrustTier::Orange: return "ORANGE (Low-Trust Quarantine)";
        case TrustTier::Red:    return "RED (Critical / Sanction)";
    }
    return "UNKNOWN";
}

inline const char* ActionName(EnforcementAction a) {
    switch (a) {
        case EnforcementAction::Allow:               return "ALLOW_STANDARD";
        case EnforcementAction::AllowWithQuarantine: return "QUARANTINE_MATCHMAKING";
        case EnforcementAction::PreLaunchGate:       return "PRE_LAUNCH_BLOCK_GATE";
        case EnforcementAction::SilentGaslight:      return "SILENT_SHADOW_GASLIGHT";
        case EnforcementAction::MidMatchKick:        return "MID_MATCH_ANOMALY_KICK";
        case EnforcementAction::DelayedBanWave:      return "DELAYED_WAVE_ENQUEUE";
        case EnforcementAction::ImmediateBan:        return "IMMEDIATE_SANCTION";
    }
    return "UNKNOWN";
}

} // namespace kry
