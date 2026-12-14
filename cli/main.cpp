#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include "../include/kry_protocol.hpp"
#include "../core/hw_attestation.hpp"
#include "../core/env_sensor.hpp"
#include "../core/usermode_shield.hpp"
#include "../core/usermode_xray.hpp"
#include "../core/deep_identity.hpp"
#include "../core/forensics_v5.hpp"
#include "../core/deep_earth_v6.hpp"
#include "../core/vm_and_os_persistence.hpp"
#include "../core/apex_predator_v7.hpp"
#include "../core/quantum_bus_net_v75.hpp"
#include "../core/human_passport_v8.hpp"
#include "../core/raw_kinematics_v9.hpp"
#include "../core/entangled_v10.hpp"
#include "../core/silicon_abyss_v11.hpp"
#include "../core/atlas_v12.hpp"
#include "../core/anti_spoofer.hpp"
#include "../core/ban_tracers.hpp"
#include "../core/trust_engine.hpp"
#include "../core/live_session.hpp"
#include "../core/kry_crypto.hpp"

#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

namespace {
std::string WideToUtf8Cli(const std::wstring& w) {
    if (w.empty()) return {};
    int sz = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (sz <= 0) return {};
    std::string out(static_cast<size_t>(sz), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), sz, nullptr, nullptr);
    return out;
}
} // namespace

int main(int argc, char** argv) {
    SetConsoleOutputCP(CP_UTF8);

    bool liveMode = false;
    bool purgeTracers = false;
    bool scanTracers = false;
    bool shutdownServer = false;
    bool flushBanWave = false;
    std::string exportDossierPath;
    std::string dumpVerbosePath;
    kry::LiveSessionConfig cfg;
    cfg.policy = kry::MakePresetPolicy(kry::AggressivenessLevel::Competitive);

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--live") liveMode = true;
        else if (a == "--consent") cfg.consent = true;
        else if (a == "--purge-tracers") purgeTracers = true;
        else if (a == "--scan-tracers") scanTracers = true;
        else if (a == "--shutdown-server") shutdownServer = true;
        else if (a == "--flush-ban-wave") flushBanWave = true;
        else if (a == "--host" && i + 1 < argc) cfg.host = argv[++i];
        else if (a == "--port" && i + 1 < argc) cfg.port = std::atoi(argv[++i]);
        else if (a == "--account" && i + 1 < argc) cfg.account = argv[++i];
        else if (a == "--seconds" && i + 1 < argc) cfg.seconds = std::atoi(argv[++i]);
        else if (a == "--admin-token" && i + 1 < argc) cfg.adminToken = argv[++i];
        else if (a == "--aggressiveness" && i + 1 < argc) cfg.policy = kry::MakePresetPolicy(kry::ParseAggressivenessLevel(argv[++i]));
        else if (a == "--sim-reid" && i + 1 < argc) cfg.simReIdProfile = argv[++i];
        else if (a == "--sim-v5" && i + 1 < argc) cfg.simV5Profile = argv[++i];
        else if (a == "--sim-v6" && i + 1 < argc) cfg.simV6Profile = argv[++i];
        else if (a == "--sim-v65" && i + 1 < argc) cfg.simV65Profile = argv[++i];
        else if (a == "--sim-v7" && i + 1 < argc) cfg.simV7Profile = argv[++i];
        else if (a == "--sim-v75" && i + 1 < argc) cfg.simV75Profile = argv[++i];
        else if (a == "--sim-v8" && i + 1 < argc) cfg.simV8Profile = argv[++i];
        else if (a == "--sim-v9" && i + 1 < argc) cfg.simV9Profile = argv[++i];
        else if (a == "--sim-v10" && i + 1 < argc) cfg.simV10Profile = argv[++i];
        else if (a == "--sim-v11" && i + 1 < argc) cfg.simV11Profile = argv[++i];
        else if (a == "--sim-v12" && i + 1 < argc) cfg.simV12Profile = argv[++i];
        else if (a == "--sim-uf30" && i + 1 < argc) cfg.simUserFirst30 = argv[++i];
        else if (a == "--sim-hv-rogue") cfg.simHvRogue = true;
        else if (a == "--sim-forge-proof") cfg.simForgeProof = true;
        else if (a == "--export-dossier" && i + 1 < argc) exportDossierPath = argv[++i];
        else if (a == "--dump-verbose" && i + 1 < argc) dumpVerbosePath = argv[++i];
    }

    if (purgeTracers) {
        std::string dir = kry::GetDefaultTracerSandboxDir();
        bool ok = kry::PurgeBanTracers(dir);
        std::cout << (ok ? ("[ok] Purged post-ban tracers: " + dir + "\n") : "[x] Failed to purge tracers.\n");
        if (!liveMode && !scanTracers) return ok ? 0 : 1;
    }
    if (scanTracers) {
        std::string dir = kry::GetDefaultTracerSandboxDir();
        auto rep = kry::ScanAndHealBanTracers(dir, false);
        std::cout << "[TRACER-SCAN] Sandbox=" << rep.sandboxRoot
                  << " | Found=" << rep.foundCount << "/" << rep.totalChannels
                  << " | RecoveredToken=" << (rep.recoveredToken.empty() ? "<none>" : rep.recoveredToken) << "\n";
        return 0;
    }
    if (flushBanWave) {
        bool ok = kry::SendServerFlushBanWave(cfg.host, cfg.port, cfg.adminToken);
        if (!shutdownServer && !liveMode) return ok ? 0 : 1;
    }
    if (shutdownServer) {
        bool ok = kry::SendServerShutdown(cfg.host, cfg.port, cfg.adminToken);
        return ok ? 0 : 1;
    }

    auto att     = kry::CollectPlatformAttestation();
    auto devices = kry::CollectHardwareTopologyGraph();
    auto drivers = kry::AuditLoadedKernelDrivers();
    auto netInfo = kry::AuditNetworkAdapters();
    auto shield  = kry::CollectUserModeShield(false);
    auto anti    = kry::CollectAntiSpooferReport(att, devices, drivers, {}, shield);
    kry::CollectUserFirst30XRay(shield, anti, att);
    kry::CollectDeepIdentityTelemetry(anti, att, devices);
    kry::CollectForensicsV5Telemetry(anti);
    kry::CollectDeepEarthV6Telemetry(anti);
    kry::CollectVmAndOsPersistenceV65(anti, att, devices);
    kry::CollectApexPredatorV7Telemetry(anti, att, devices);
    kry::CollectQuantumBusAndNetPhysicsV75(anti);
    kry::CollectHumanBehavioralDnaV8(anti);
    kry::CollectRawKinematicsAndHidSyncV9(anti, 120);
    kry::CollectSiliconAbyssV11(anti, att);
    kry::CollectHardwareAtlasV12(anti, att, devices);

    kry::TelemetryBundle b;
    b.attestation = att;
    b.devices     = devices;
    b.drivers     = drivers;
    b.network     = netInfo;
    b.shield      = shield;
    b.antiSpoofer = anti;
    kry::TrustEngine eng(cfg.policy);
    auto sc = eng.EvaluateScore(b);
    auto pol = eng.DecidePolicy(b, sc, 1);

    if (!exportDossierPath.empty()) {
        std::string salt = "KRY_LOCAL_DOSSIER_2026";
        auto h = [&](const char* dom, const std::string& v) {
            return kry::PrivacyHashAnchor(salt, dom, v.empty() ? "none" : v);
        };
        std::string dossierId = "KRYM-" + kry::Sha256HexStr(
            anti.tpmEkAnchorSha256 + "|" + anti.pcieTopoHash + "|" + anti.osMachineSidAnchor).substr(0, 14);
        std::ofstream df(exportDossierPath, std::ios::trunc);
        if (!df.is_open()) {
            std::cerr << "[x] Cannot write dossier: " << exportDossierPath << "\n";
            return 1;
        }
        df << "{\n"
           << "  \"dossierId\": \"" << dossierId << "\",\n"
           << "  \"generatedEpoch\": " << static_cast<uint64_t>(std::time(nullptr)) << ",\n"
           << "  \"summary\": {\n"
           << "    \"trustScore\": " << sc.totalScore << ",\n"
           << "    \"tier\": \"" << kry::TierName(sc.tier) << "\",\n"
           << "    \"action\": \"" << kry::ActionName(pol.action) << "\",\n"
           << "    \"guestVm\": " << (anti.isGuestVm ? "true" : "false") << ",\n"
           << "    \"guestVmType\": \"" << anti.guestVmType << "\",\n"
           << "    \"cloudPc\": " << (anti.isCloudOrRemotePc ? "true" : "false") << ",\n"
           << "    \"dmaRisk\": " << anti.dmaRiskScore << ",\n"
           << "    \"loaderPaleoScore\": " << anti.loaderPaleoScore << ",\n"
           << "    \"contradictions\": " << anti.contradictionCount << "\n"
           << "  },\n"
           << "  \"coreHardware\": {\n"
           << "    \"tpmEkHash\": \"" << h("tpmEk", anti.tpmEkAnchorSha256) << "\",\n"
           << "    \"tpmResetCount\": " << anti.tpmResetCount << ",\n"
           << "    \"sysUuidHash\": \"" << h("uuid", att.fw.sysUuid) << "\",\n"
           << "    \"cpuSigHash\": \"" << h("cpu", std::to_string(anti.cpuidLeaf1Sig)) << "\",\n"
           << "    \"gpuAnchorHash\": \"" << h("gpu", anti.gpuAnchorHex) << "\",\n"
           << "    \"compositeGraphHash\": \"" << h("graph", anti.compositeHardwareGraphHash) << "\"\n"
           << "  },\n"
           << "  \"siliconPhysics\": {\n"
           << "    \"puf4Crystal\": \"" << h("puf4", anti.siliconPuf4CrystalHash) << "\",\n"
           << "    \"vblankPpm\": " << std::fixed << std::setprecision(1) << anti.vblankQpcPpm << ",\n"
           << "    \"gpuPpm\": " << anti.gpuQpcPpmDrift << ",\n"
           << "    \"dramRowNs\": " << anti.dramRowMissNs << ",\n"
           << "    \"dramSilicon\": \"" << anti.dramSiliconHash << "\",\n"
           << "    \"nvme4kP50Us\": " << anti.nvme4kP50Us << ",\n"
           << "    \"nvmeCurve\": \"" << anti.nvmeCurveHash << "\",\n"
           << "    \"busClflushP50Cyc\": " << std::setprecision(0) << anti.clflushP50Cycles << ",\n"
           << "    \"busJitterRatio\": " << std::setprecision(2) << anti.dmaBusJitterRatio << ",\n"
           << "    \"busPhysics\": \"" << anti.busPhysicsHash << "\",\n"
           << "    \"gpuVfSilicon\": \"" << h("degpu", anti.gpuVfSiliconHash) << "\",\n"
           << "    \"cpuHybridMix\": \"" << h("decpu", anti.cpuHybridSiliconHash) << "\"\n"
           << "  },\n"
           << "  \"topologyAndPeripherals\": {\n"
           << "    \"pcieSlots\": " << anti.pcieSlotCount << ",\n"
           << "    \"pcieTopo\": \"" << h("pcie", anti.pcieTopoHash) << "\",\n"
           << "    \"acpiTables\": " << anti.acpiDirTableCount << ",\n"
           << "    \"acpiBytes\": " << anti.acpiDirTotalBytes << ",\n"
           << "    \"acpiDir\": \"" << h("acpidir", anti.acpiTableDirHash) << "\",\n"
           << "    \"hidFleetCount\": " << anti.hidFleetCount << ",\n"
           << "    \"hidFleet\": \"" << h("hidf", anti.hidFleetHash) << "\",\n"
           << "    \"audioJacks\": " << anti.audioJackCount << ",\n"
           << "    \"audioNotPresent\": " << anti.audioNotPresentCount << ",\n"
           << "    \"audioDeep\": \"" << h("deaud", anti.audioDeepJackHash) << "\",\n"
           << "    \"gfxCfgMonitors\": " << anti.gfxConfigMonitorCount << ",\n"
           << "    \"mmDevHistory\": " << anti.mmDevicesHistCount << ",\n"
           << "    \"homeEcoDevices\": " << anti.homeEcoDeviceCount << ",\n"
           << "    \"ramMb\": " << anti.installedRamMb << ",\n"
           << "    \"diskGb\": " << anti.totalLogicalDiskGb << ",\n"
           << "    \"fonts\": " << anti.installedFontCount << "\n"
           << "  },\n"
           << "  \"scorchedOsDna\": {\n"
           << "    \"anchorsCollected\": " << anti.osBirthAnchorsCollected << ",\n"
           << "    \"machineSid\": \"" << h("ossid", anti.osMachineSidAnchor) << "\",\n"
           << "    \"dir100nsBirth\": \"" << h("osdir", anti.osDirBirth100nsAnchor) << "\",\n"
           << "    \"deepOsGuids\": \"" << h("osgid", anti.osGuidDeepAnchor) << "\",\n"
           << "    \"cbsWmiBirth\": \"" << h("oscbs", anti.osCbsWmiBirthAnchor) << "\",\n"
           << "    \"profileBirth\": \"" << h("osprf", anti.osProfileBirthAnchor) << "\",\n"
           << "    \"rootCaCount\": " << anti.rootCaCount << ",\n"
           << "    \"ntGlobalPhysDrives\": " << anti.ntGlobalPhysDrives << "\n"
           << "  },\n"
           << "  \"networkAndRouter\": {\n"
           << "    \"netPhysics\": \"" << anti.netPhysicsSummary << "\",\n"
           << "    \"vpnSplitRoute\": " << (anti.vpnSplitRouteDetected ? "true" : "false") << ",\n"
           << "    \"routerIcmpTtl\": " << anti.routerIcmpTtl << ",\n"
           << "    \"routerIcmpRttMs\": " << anti.routerIcmpRttMs << ",\n"
           << "    \"routerSilicon\": \"" << h("rtrsil", anti.routerSiliconHash) << "\",\n"
           << "    \"ja4Transport\": \"" << h("ja4t", anti.ja4TransportHash) << "\",\n"
           << "    \"nicLuids\": " << anti.nicIfLuidCount << ",\n"
           << "    \"dhcpLease\": \"" << h("dedhc", anti.dhcpLeaseHash) << "\"\n"
           << "  },\n"
           << "  \"humanBehavioralPassport\": {\n"
           << "    \"zeroPiiGuarantee\": true,\n"
           << "    \"behavDigest64d\": \"" << anti.humanBehavDigest << "\",\n"
           << "    \"motorMaturity\": " << std::fixed << std::setprecision(2) << anti.humanMotorMaturity << ",\n"
           << "    \"microTremorNaturalness\": " << anti.humanMicroTremorNat << ",\n"
           << "    \"ergoMouseSpeed\": " << anti.humanErgoMouseSpeed << ",\n"
           << "    \"ergoUiDpi\": " << anti.humanErgoDpi << ",\n"
           << "    \"ergoKbdLayouts\": " << anti.humanErgoKbdLayouts << ",\n"
           << "    \"rawInputActive\": " << (anti.rawInputWindowActive ? "true" : "false") << ",\n"
           << "    \"tremor8To12HzRatio\": " << std::setprecision(2) << anti.tremor8To12HzRatio << ",\n"
           << "    \"hidDualInjection\": " << (anti.hidDualInjectionSuspected ? "true" : "false") << ",\n"
           << "    \"hidCrystalSync\": \"" << anti.hidCrystalSyncHash << "\"\n"
           << "  },\n"
           << "  \"siliconAbyssV11\": {\n"
           << "    \"gpuComputeActive\": " << (anti.v11GpuComputeActive ? "true" : "false") << ",\n"
           << "    \"gpuAluBankRatio\": " << std::setprecision(3) << anti.v11GpuAluBankRatio << ",\n"
           << "    \"gpuStrideRatio\": " << anti.v11GpuStrideRatio << ",\n"
           << "    \"gpuComputePuf\": \"" << h("v11gpu", anti.v11GpuComputePufHash) << "\",\n"
           << "    \"cpuMicrocodeArch\": \"" << h("v11cpu", anti.v11CpuMicrocodeArchHash) << "\",\n"
           << "    \"coreSmtPingNs\": " << std::setprecision(1) << anti.v11CoreSmtPingNs << ",\n"
           << "    \"coreFarPingNs\": " << anti.v11CoreFarPingNs << ",\n"
           << "    \"coreMatrix\": \"" << h("v11cmtx", anti.v11CoreMatrixHash) << "\",\n"
           << "    \"smbiosStruct\": \"" << h("v11smb", anti.v11SmbiosStructHash) << "\",\n"
           << "    \"acpiFirmware\": \"" << h("v11acpi", anti.v11AcpiFirmwareHash) << "\",\n"
           << "    \"acpiHasTpm2Table\": " << (anti.v11AcpiHasTpm2Table ? "true" : "false") << ",\n"
           << "    \"tpmCapVendor\": \"" << anti.v11TpmCapVendorStr << "\",\n"
           << "    \"tpmCapFwVer\": \"" << anti.v11TpmCapFwVer << "\",\n"
           << "    \"tpmCapHash\": \"" << h("v11tpmc", anti.v11TpmCapHash) << "\",\n"
           << "    \"displayColorimetry\": \"" << h("v11dcol", anti.v11DisplayColorimetryHash) << "\",\n"
           << "    \"bluetoothPresent\": " << (anti.v11BluetoothPresent ? "true" : "false") << ",\n"
           << "    \"bluetoothRadio\": \"" << h("v11bth", anti.v11BluetoothRadioHash) << "\",\n"
           << "    \"pcieSubsysCount\": " << anti.v11PcieSubsysCount << ",\n"
           << "    \"usbContainerCount\": " << anti.v11UsbContainerCount << ",\n"
           << "    \"pcieSubsysLoc\": \"" << h("v11psub", anti.v11PcieSubsysLocHash) << "\",\n"
           << "    \"deviceBirthSkewDays\": " << anti.v11DeviceBirthSkewDays << ",\n"
           << "    \"fixedDriveCount\": " << anti.v11FixedDriveCount << ",\n"
           << "    \"multiDriveGeom\": \"" << h("v11mdrv", anti.v11MultiDriveGeomHash) << "\",\n"
           << "    \"dhcpv6Duid\": \"" << h("v11duid", anti.v11Dhcpv6DuidHash) << "\",\n"
           << "    \"dhcpv6DuidEpochSec\": " << anti.v11Dhcpv6DuidEpochSec << ",\n"
           << "    \"netGraveyardCount\": " << anti.v11NetGraveyardCount << ",\n"
           << "    \"netGraveyard\": \"" << h("v11ngrv", anti.v11NetGraveyardHash) << "\",\n"
           << "    \"driverStorePkgs\": " << anti.v11DriverStorePkgCount << ",\n"
           << "    \"driverStoreFossil\": \"" << h("v11drvs", anti.v11DriverStoreFossilHash) << "\",\n"
           << "    \"cbsPkgs\": " << anti.v11CbsPkgCount << ",\n"
           << "    \"cbsServicing\": \"" << h("v11cbss", anti.v11CbsServicingHash) << "\",\n"
           << "    \"contradictions\": " << anti.v11ContradictionCount << ",\n"
           << "    \"contradictionSummary\": \"" << anti.v11ContradictionSummary << "\"\n"
           << "  },\n"
           << "  \"hardwareAtlasV12\": {\n"
           << "    \"apisChecked\": " << anti.v12ApisChecked << ",\n"
           << "    \"apisInlineHooked\": " << anti.v12ApisInlineHooked << ",\n"
           << "    \"hookedApiNames\": \"" << anti.v12HookedApiNames << "\",\n"
           << "    \"detectedBoardOem\": \"" << anti.v12DetectedBoardOem << "\",\n"
           << "    \"oemQuirkBenign\": " << (anti.v12OemQuirkBenign ? "true" : "false") << ",\n"
           << "    \"oemVendorConflict\": " << (anti.v12OemVendorConflict ? "true" : "false") << ",\n"
           << "    \"tier1OemBlankDmi\": " << (anti.v12Tier1OemBlankDmi ? "true" : "false") << ",\n"
           << "    \"storageGrammarViolations\": " << anti.v12StorageGrammarViolations << ",\n"
           << "    \"storageGrammarDetails\": \"" << anti.v12StorageGrammarDetails << "\",\n"
           << "    \"nicOuiMismatch\": " << (anti.v12NicOuiMismatch ? "true" : "false") << ",\n"
           << "    \"contradictions\": " << anti.v12ContradictionCount << ",\n"
           << "    \"contradictionSummary\": \"" << anti.v12ContradictionSummary << "\"\n"
           << "  },\n"
           << "  \"deviceLedgerTokenCount\": " << anti.uniqueDeviceLedgerTokens.size() << ",\n"
           << "  \"deviceLedgerTokens\": [";
        for (size_t i = 0; i < anti.uniqueDeviceLedgerTokens.size(); ++i) {
            if (i) df << ", ";
            df << "\"" << anti.uniqueDeviceLedgerTokens[i] << "\"";
        }
        df << "]\n}\n";
        df.close();
        std::cout << "[ok] Exported compact Permanent Machine Dossier (" << dossierId << ") -> " << exportDossierPath << "\n";
        if (dumpVerbosePath.empty()) return 0;
    }

    if (!dumpVerbosePath.empty()) {
        std::ofstream vf(dumpVerbosePath, std::ios::trunc);
        if (!vf.is_open()) {
            std::cerr << "[x] Cannot write verbose dump: " << dumpVerbosePath << "\n";
            return 1;
        }
        auto dna44 = kry::BuildSpooferDnaVector44(anti, 0, anti.ntApiSplitDetected, anti.hiveGenealogyAnomaly);
        auto hw32  = kry::BuildMachineEnvVector32(anti);
        vf << "=================================================================================\n"
           << "  KRY IDENTITY SHIELD 1.0 — FULL LOCAL VERBOSE DIAGNOSTIC DUMP (LOCAL PC ONLY!)\n"
           << "  Generated Epoch: " << static_cast<uint64_t>(std::time(nullptr)) << "\n"
           << "=================================================================================\n\n"
           << "[SECTION 1] TRUST SCORE & POLICY VERDICT\n"
           << "  TotalScore=" << sc.totalScore << "/100 | Tier=" << kry::TierName(sc.tier)
           << " | Action=" << kry::ActionName(pol.action) << "\n"
           << "  Axes: HW=" << sc.hardwareScore << " Platform=" << sc.platformScore
           << " Kernel=" << sc.kernelScore << " Env=" << sc.environmentScore
           << " Net=" << sc.networkScore << " DeviceWorst=" << sc.deviceWorstScore
           << " Lowest=" << sc.lowestCategoryName << "(" << sc.lowestCategoryScore << ")\n"
           << "  SpooferDetected=" << (anti.spooferDetected ? "YES" : "NO")
           << " | ContradictionsV6=" << anti.contradictionCount << "(" << anti.contradictionSummary << ")"
           << " | ContradictionsV11=" << anti.v11ContradictionCount << "(" << anti.v11ContradictionSummary << ")\n\n"

           << "[SECTION 2] PLATFORM ATTESTATION & HYPERVISOR / VBS\n"
           << "  UEFI=" << att.uefiMode << " SecureBoot=" << att.secureBootOn
           << " VBS=" << att.vbsStatus << " HVCI=" << att.hvciRunning << " IOMMU=" << att.iommuDmaProt << "\n"
           << "  TPM: Present=" << att.tpmPresent << " Ready=" << att.tpmReady << " Spec=" << att.tpmSpecMajor
           << " TCG2Log=" << att.tcg2LogReadable << "(" << att.tcgLogBytes << "B) ResetCnt=" << anti.tpmResetCount
           << " EkPinned=" << anti.tpmEkCertCaPinned << " CapVendor=" << anti.v11TpmCapVendorStr
           << " CapFw=" << anti.v11TpmCapFwVer << "\n"
           << "  SMBIOS: Vendor=" << att.fw.sysVendor << " Product=" << att.fw.sysProduct
           << " BIOS=" << anti.biosType0Info << " RegVendor=" << anti.regBiosVendor
           << " RegProduct=" << anti.regBiosProduct << "\n"
           << "  HV: Vendor=" << att.hv.hvVendor << " Risk=" << att.hv.hvRiskScore
           << "/100 BaselineRdtsc=" << att.hv.baselineRdtscCycles << " CpuidVmExit=" << att.hv.cpuidVmExitCycles
           << " CrossCoreRatio=" << att.hv.crossCoreTscSpoofRatio << " GuestVM=" << (anti.isGuestVm ? "YES" : "NO")
           << "(" << anti.guestVmType << ", conf=" << anti.guestVmConfidence << ", evid=" << anti.guestVmEvidence << ")\n\n"

           << "[SECTION 3] SILICON PHYSICS (STRATUM 0) & FIRMWARE (STRATUM 1)\n"
           << "  D3D11_GPU_PUF: Active=" << anti.v11GpuComputeActive << " FreqHz=" << anti.v11GpuTimestampFreqHz
           << " Alu/Bank=" << std::fixed << std::setprecision(4) << anti.v11GpuAluBankRatio
           << " Stride/Alu=" << anti.v11GpuStrideRatio << " Hash=" << anti.v11GpuComputePufHash << "\n"
           << "  CoreMatrix: SMT=" << std::setprecision(2) << anti.v11CoreSmtPingNs << "ns Far=" << anti.v11CoreFarPingNs
           << "ns Hash=" << anti.v11CoreMatrixHash << " | CpuMicrocodeArch=" << anti.v11CpuMicrocodeArchHash << "\n"
           << "  4-Crystal PUF: Hash=" << anti.siliconPuf4CrystalHash << " VBlank=" << anti.vblankQpcPpm
           << "ppm GPU=" << anti.gpuQpcPpmDrift << "ppm Audio=" << anti.audioDspQpcPpm << "ppm\n"
           << "  DRAM Row-Buffer: L1=" << anti.dramL1Ns << "ns L3=" << anti.dramL3MissNs << "ns Row=" << anti.dramRowMissNs
           << "ns Hash=" << anti.dramSiliconHash << "\n"
           << "  NVMe 4K Curve: p50=" << anti.nvme4kP50Us << "us p99=" << anti.nvme4kP99Us << "us Hash=" << anti.nvmeCurveHash << "\n"
           << "  CLFLUSH Bus: p50=" << anti.clflushP50Cycles << "c p95=" << anti.clflushP99Cycles
           << "c ratio=" << anti.dmaBusJitterRatio << "x Hash=" << anti.busPhysicsHash
           << " | MemTripwire=" << anti.memTripwirePagesTripped << "/" << anti.memTripwirePagesArmed << "\n"
           << "  SMBIOS_StructHash=" << anti.v11SmbiosStructHash << " | ACPI_FW_Hash=" << anti.v11AcpiFirmwareHash
           << " (SSDT=" << anti.v11AcpiSsdtCount << ", TPM2Table=" << anti.v11AcpiHasTpm2Table << ")\n"
           << "  DisplayColorimetryHash=" << anti.v11DisplayColorimetryHash
           << " | BluetoothPresent=" << anti.v11BluetoothPresent << " (" << anti.v11BluetoothRadioHash << ")\n\n"

           << "[SECTION 4] ALL STORAGE DRIVES (" << anti.drives.size() << " channels, " << anti.v11FixedDriveCount << " fixed volumes)\n";
        for (size_t i = 0; i < anti.drives.size(); ++i) {
            const auto& d = anti.drives[i];
            vf << "  Drive[" << i << "] path=" << d.drivePath << " prod=" << d.ioctlProduct
               << " fw=" << d.ioctlFwRevision;
            if (d.smartReadable) {
                vf << " smartHrs=" << d.powerOnHours << " cycles=" << d.powerCycles << " wear=" << d.wearPct;
            } else {
                vf << " smart=RING3_UNPRIVILEGED(n/a)";
            }
            vf << " mismatch=" << d.serialMismatch << " synth=" << d.syntheticPattern << "\n";
        }
        vf << "  MultiDriveGeomHash=" << anti.v11MultiDriveGeomHash << " | NvmeGeomHash=" << anti.nvmeGeomHash
           << " | UsnLayoutHash=" << anti.storageUsnLayoutHash << "\n\n"

           << "[SECTION 5] ALL NETWORK INTERFACES (" << anti.nics.size() << " active) & ROUTER PHYSICS\n";
        for (size_t i = 0; i < anti.nics.size(); ++i) {
            const auto& n = anti.nics[i];
            vf << "  NIC[" << i << "] desc=" << n.description << " guid=" << n.adapterGuid
               << " ndisOk=" << n.ndisQueried << " spoof=" << n.macSpoofDetected << "\n";
        }
        vf << "  NetPhysics=" << anti.netPhysicsSummary << " | VpnSplit=" << anti.vpnSplitRouteDetected
           << " | RouterTTL=" << anti.routerIcmpTtl << " | RouterRTT=" << anti.routerIcmpRttMs << "ms"
           << " | RouterSil=" << anti.routerSiliconHash << " | JA4T=" << anti.ja4TransportHash
           << " | Dhcpv6DUID=" << anti.v11Dhcpv6DuidHash << " (OOBE=" << anti.v11Dhcpv6DuidEpochSec
           << ", MacMatch=" << anti.v11Dhcpv6DuidMacMatchLive << ")\n\n"

           << "[SECTION 6] ALL EDID MONITORS (" << anti.edidAnchors.size() << ")\n";
        for (size_t i = 0; i < anti.edidAnchors.size(); ++i) {
            const auto& e = anti.edidAnchors[i];
            vf << "  Monitor[" << i << "] model=" << e.modelName << " mfg=" << e.mfgYear << "W" << e.mfgWeek
               << " edidSha256=" << e.rawEdidSha256 << "\n";
        }
        vf << "\n[SECTION 7] SCORCHED-OS & OS ARCHAEOLOGY (9 ANCHORS)\n"
           << "  MachineSID=" << anti.osMachineSidAnchor << "\n"
           << "  Dir100ns=" << anti.osDirBirth100nsAnchor << "\n"
           << "  DeepGUID=" << anti.osGuidDeepAnchor << "\n"
           << "  CBS/WMI=" << anti.osCbsWmiBirthAnchor << "\n"
           << "  ProfileBirth=" << anti.osProfileBirthAnchor << " (Profiles=" << anti.osUserProfileCount << ")\n"
           << "  Dhcpv6DUID=" << anti.v11Dhcpv6DuidHash << "\n"
           << "  NetGraveyard=" << anti.v11NetGraveyardHash << " (Count=" << anti.v11NetGraveyardCount << ")\n"
           << "  DriverStoreFossil=" << anti.v11DriverStoreFossilHash << " (Pkgs=" << anti.v11DriverStorePkgCount << ")\n"
           << "  CBSServicing=" << anti.v11CbsServicingHash << " (Pkgs=" << anti.v11CbsPkgCount << ")\n"
           << "  LoaderPaleoScore=" << anti.loaderPaleoScore << "/100 (CacheEntries=" << anti.paleoTotalEntries
           << ", Wiped=" << anti.paleoHistoryWiped << ", Evid=" << anti.loaderPaleoEvidence << ")\n"
           << "  DMA_Risk=" << anti.dmaRiskScore << "/100 (" << anti.dmaEvidence << ") | CloudPC=" << anti.cloudPcType << "\n\n"

           << "[SECTION 8] USER-MODE SHIELD & X-RAY\n"
           << "  NtdllStubsVerified=" << shield.ntdllStubsVerified << " Clean=" << shield.ntdllClean
           << " | Threads=" << shield.threadCount << " Susp=" << shield.suspiciousThreads << " HWBP=" << shield.hwbpThreads
           << " | ForeignHandles=" << shield.foreignHandleCount << " SuspHandles=" << shield.suspiciousHandleCount
           << " | ETWIntact=" << shield.etwEventWriteIntact << " Sessions=" << shield.etwActiveSessions
           << " | ArpNeighbors=" << shield.arpNeighborCount << " DnsCache=" << shield.dnsCacheCount
           << " | HydraMines=" << shield.hydraMinePagesTripped << "/" << shield.hydraMinePagesArmed
           << " | ModuleStomp=" << anti.moduleStompDllsChecked << " DLLs (" << anti.moduleStompDetails << ")\n\n"

           << "[SECTION 9] NEURAL FEATURE VECTORS (ZERO-PII)\n"
           << "  DeviceLedgerTokens (" << anti.uniqueDeviceLedgerTokens.size() << "):\n";
        for (size_t i = 0; i < anti.uniqueDeviceLedgerTokens.size(); ++i) {
            vf << "    [" << std::setw(2) << i << "] " << anti.uniqueDeviceLedgerTokens[i] << "\n";
        }
        vf << "  BioMotorVec24 (" << anti.bioMotorVec24.size() << "):\n    ";
        for (size_t i = 0; i < anti.bioMotorVec24.size(); ++i) {
            if (i && i % 8 == 0) vf << "\n    ";
            vf << "b" << std::setw(2) << std::setfill('0') << i << "=" << std::setfill(' ') << std::setprecision(4) << anti.bioMotorVec24[i] << " ";
        }
        vf << "\n  HumanBehavVec64 (" << anti.humanBehavVec64.size() << "):\n    ";
        for (size_t i = 0; i < anti.humanBehavVec64.size(); ++i) {
            if (i && i % 8 == 0) vf << "\n    ";
            vf << "h" << std::setw(2) << std::setfill('0') << i << "=" << std::setfill(' ') << std::setprecision(4) << anti.humanBehavVec64[i] << " ";
        }
        vf << "\n  MachineEnvVec32 (" << hw32.size() << ", for KryEntangledNet CLIP):\n    ";
        for (size_t i = 0; i < hw32.size(); ++i) {
            if (i && i % 8 == 0) vf << "\n    ";
            vf << "m" << std::setw(2) << std::setfill('0') << i << "=" << std::setfill(' ') << std::setprecision(4) << hw32[i] << " ";
        }
        vf << "\n  SpooferDnaVec44 (" << dna44.size() << ", for KrySpooferDnaV6):\n    ";
        for (size_t i = 0; i < dna44.size(); ++i) {
            if (i && i % 8 == 0) vf << "\n    ";
            vf << "d" << std::setw(2) << std::setfill('0') << i << "=" << std::setfill(' ') << std::setprecision(3) << dna44[i] << " ";
        }
        vf << "\n\n";

        // Section 10: ALL Raw ACPI Tables
        vf << "[SECTION 10] RAW ACPI FIRMWARE TABLES\n";
        UINT acpiEnumSz = EnumSystemFirmwareTables('ACPI', nullptr, 0);
        if (acpiEnumSz >= 4 && acpiEnumSz < 64 * 1024) {
            std::vector<DWORD> ids(acpiEnumSz / 4);
            UINT got = EnumSystemFirmwareTables('ACPI', ids.data(), acpiEnumSz);
            for (size_t i = 0; i < got / 4; ++i) {
                char tag[5]{};
                std::memcpy(tag, &ids[i], 4);
                UINT tSz = GetSystemFirmwareTable('ACPI', ids[i], nullptr, 0);
                std::string oemInfo;
                if (tSz >= 36 && tSz < 512 * 1024) {
                    std::vector<uint8_t> tb(tSz);
                    if (GetSystemFirmwareTable('ACPI', ids[i], tb.data(), tSz) == tSz) {
                        auto cleanStr = [](const uint8_t* p, size_t n) {
                            std::string s;
                            for (size_t j = 0; j < n; ++j) if (p[j] >= 32 && p[j] <= 126) s.push_back(static_cast<char>(p[j]));
                            return s;
                        };
                        oemInfo = " OEM=" + cleanStr(tb.data() + 10, 6) + " Tab=" + cleanStr(tb.data() + 16, 8);
                    }
                }
                vf << "  ACPI[" << std::setw(2) << i << "] " << tag << " (" << tSz << " B)" << oemInfo << "\n";
            }
        }
        vf << "\n";

        // Section 11: ALL Hardware Topology Devices
        vf << "[SECTION 11] HARDWARE TOPOLOGY GRAPH DEVICES (" << devices.size() << " nodes)\n";
        for (size_t i = 0; i < devices.size(); ++i) {
            const auto& dv = devices[i];
            vf << "  DEV[" << std::setw(3) << i << "] [" << dv.category << "] " << dv.name
               << " | HWID=" << dv.hardwareId << " | Drv=" << dv.driverName
               << " | CodeCap=" << dv.codeCapable << " | Trust=" << dv.deviceTrustScore << "\n";
        }
        vf << "\n";

        // Section 12: ALL Loaded Kernel Drivers Audited from Ring-3
        vf << "[SECTION 12] LOADED KERNEL DRIVERS AUDITED (" << drivers.size() << " modules)\n";
        for (size_t i = 0; i < drivers.size(); ++i) {
            const auto& dr = drivers[i];
            vf << "  DRV[" << std::setw(3) << i << "] " << dr.name
               << " | Signed=" << dr.signedMicrosoftOrVendor
               << " | LegacyBYOVD=" << dr.flaggedLegacyByovd
               << " | Ver=" << dr.fileVersion
               << " | Signer=" << dr.signerSubject << "\n";
        }
        vf << "\n";

        // Section 13: ALL Historical Tcpip + NetBT Interface GUIDs
        vf << "[SECTION 13] NETWORK INTERFACE GRAVEYARD (Tcpip + NetBT GUIDs)\n";
        const wchar_t* kNetKeys[2] = {
            L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces",
            L"SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters\\Interfaces"
        };
        int ngIdx = 0;
        for (int k = 0; k < 2; ++k) {
            HKEY hk = nullptr;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kNetKeys[k], 0, KEY_READ, &hk) == ERROR_SUCCESS) {
                wchar_t sub[128]{};
                for (DWORD i = 0; i < 512; ++i) {
                    DWORD sl = 128;
                    if (RegEnumKeyExW(hk, i, sub, &sl, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
                    vf << "  NET[" << std::setw(3) << ngIdx++ << "] " << (k == 0 ? "Tcpip" : "NetBT")
                       << "\\" << WideToUtf8Cli(sub) << "\n";
                }
                RegCloseKey(hk);
            }
        }
        vf << "\n";

        // Section 14: ALL DriverStore\FileRepository Packages
        vf << "[SECTION 14] DRIVERSTORE GEOLOGICAL STRATUM (C:\\Windows\\System32\\DriverStore\\FileRepository)\n";
        WIN32_FIND_DATAW fd{};
        HANDLE hf = FindFirstFileW(L"C:\\Windows\\System32\\DriverStore\\FileRepository\\*", &fd);
        int dsIdx = 0;
        if (hf != INVALID_HANDLE_VALUE) {
            do {
                if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || fd.cFileName[0] == L'.') continue;
                SYSTEMTIME st{};
                FileTimeToSystemTime(&fd.ftCreationTime, &st);
                vf << "  DRVSTORE[" << std::setw(3) << dsIdx++ << "] "
                   << st.wYear << "-" << std::setw(2) << std::setfill('0') << st.wMonth << "-"
                   << std::setw(2) << st.wDay << std::setfill(' ') << " | " << WideToUtf8Cli(fd.cFileName) << "\n";
            } while (FindNextFileW(hf, &fd));
            FindClose(hf);
        }
        vf << "\n";

        // Section 15: CBS Servicing Packages (first 150 + total count)
        vf << "[SECTION 15] CBS SERVICING PACKAGES (C:\\Windows\\servicing\\Packages\\*.mum)\n";
        hf = FindFirstFileW(L"C:\\Windows\\servicing\\Packages\\*.mum", &fd);
        int cbsIdx = 0;
        if (hf != INVALID_HANDLE_VALUE) {
            do {
                if (cbsIdx < 150) {
                    SYSTEMTIME st{};
                    FileTimeToSystemTime(&fd.ftCreationTime, &st);
                    vf << "  CBS[" << std::setw(4) << cbsIdx << "] "
                       << st.wYear << "-" << std::setw(2) << std::setfill('0') << st.wMonth << "-"
                       << std::setw(2) << st.wDay << std::setfill(' ') << " | " << WideToUtf8Cli(fd.cFileName) << "\n";
                }
                cbsIdx++;
            } while (FindNextFileW(hf, &fd));
            FindClose(hf);
        }
        if (cbsIdx > 150) {
            vf << "  ... (" << (cbsIdx - 150) << " more .mum packages hashed into cbsServicing=" << anti.v11CbsServicingHash
               << "; total=" << cbsIdx << ")\n";
        }

        vf.close();
        std::cout << "[ok] Exported FULL Verbose Local Diagnostic Dump -> " << dumpVerbosePath << "\n";
        return 0;
    }

    if (liveMode) {
        cfg.localTrustScore = sc.totalScore;
        cfg.worstDeviceTrust = sc.deviceWorstScore;
        cfg.lowestCategory = sc.lowestCategoryName;
        return kry::RunLiveSession(cfg, att, anti);
    }

    std::cout << "=================================================================\n"
              << "  KRY Identity Shield 1.0 — Pure Ring-3 Hardware Identity & Anti-Spoofing CLI\n"
              << "=================================================================\n"
              << "  TPM 2.0 Hardware    : " << (anti.tpmEkReadable ? "PRESENT" : "MISSING")
              << " | EKCertCA=" << (anti.tpmEkCertCaPinned ? "PINNED" : "UNCACHED")
              << " | ResetCnt=" << anti.tpmResetCount << "\n"
              << "  Hypervisor / VM     : Vendor=" << att.hv.hvVendor << " | Risk=" << att.hv.hvRiskScore << "/100\n"
              << "  4-Crystal SiliconPUF: Hash=" << anti.siliconPuf4CrystalHash
              << " | VBlank=" << std::fixed << std::setprecision(0) << anti.vblankQpcPpm
              << "ppm | GPU=" << anti.gpuQpcPpmDrift << "ppm\n"
              << "  Forensics 5.0 Phys  : DRAM(L1=" << std::setprecision(1) << anti.dramL1Ns
              << "ns L3=" << anti.dramL3MissNs << "ns Row=" << anti.dramRowMissNs
              << "ns Hash=" << anti.dramSiliconHash << ") | NVMe4K(p50=" << anti.nvme4kP50Us
              << "us p99=" << anti.nvme4kP99Us << "us Hash=" << anti.nvmeCurveHash << ")\n"
              << "  Forensics 5.0 Mem   : ModuleStomp(" << anti.moduleStompDllsChecked << " DLLs -> "
              << anti.moduleStompDetails << ") | SleepObf=" << anti.sleepObfSuspects
              << " | BioStab=" << std::setprecision(2) << anti.bioMotorStability << "\n"
              << "  Deep Identity 4.0   : PCIe=" << anti.pcieSlotCount
              << " | ACPI=" << anti.acpiDirTableCount << "/" << anti.acpiDirTotalBytes << "B"
              << " | HID=" << anti.hidFleetCount << " | AudioHW=" << anti.audioHwEndpointCount
              << " | RAM=" << anti.installedRamMb << "MB | Disk=" << anti.totalLogicalDiskGb
              << "GB | Fonts=" << anti.installedFontCount
              << " | DeviceLedgerTokens=" << anti.uniqueDeviceLedgerTokens.size() << "\n"
              << "  Deep-Earth 6.0 Phys : GPU_VRAM=" << anti.gpuDedicatedVramMb << "MB(" << anti.gpuVfSiliconHash
              << ") | CPU_Hyb=" << anti.cpuHybridClassCount << "cls/Mix=" << std::setprecision(2) << anti.cpuInstrMixRatio
              << "(" << anti.cpuHybridSiliconHash << ") | AudioJacks=" << anti.audioJackCount
              << "/NotPres=" << anti.audioNotPresentCount << "\n"
              << "  Deep-Earth 6.0 Foss : GfxCfgMons=" << anti.gfxConfigMonitorCount
              << " | MMDevHist=" << anti.mmDevicesHistCount << " | HomeEco=" << anti.homeEcoDeviceCount
              << " | UEFI_BCD=" << anti.uefiBootEntryCount << " | RootCA=" << anti.rootCaCount
              << "/NGC=" << anti.ngcContainerCount << " | PwrMask=0x" << std::hex << anti.powerCapsMask << std::dec << "\n"
              << "  Deep-Earth 6.0 NTObj: GlobalPhysDrv=" << anti.ntGlobalPhysDrives
              << " | SuspDev=" << anti.ntDeviceSuspCount << " | NIC_LUIDs=" << anti.nicIfLuidCount
              << " | Contradictions=" << anti.contradictionCount << "(" << anti.contradictionSummary << ")\n"
              << "  Guest VM 6.5 Guard  : IsGuestVM=" << (anti.isGuestVm ? "YES" : "NO")
              << " | Type=" << anti.guestVmType << " | Conf=" << anti.guestVmConfidence
              << "/100 | Evidence=" << anti.guestVmEvidence << "\n"
              << "  Scorched-OS 6.5 DNA : Anchors=" << anti.osBirthAnchorsCollected << "/5"
              << " | MachineSID=" << (anti.osMachineSidAnchor.empty() ? "none" : anti.osMachineSidAnchor.substr(0, 12))
              << " | Dir100ns=" << (anti.osDirBirth100nsAnchor.empty() ? "none" : anti.osDirBirth100nsAnchor.substr(0, 12))
              << " | DeepGUID=" << (anti.osGuidDeepAnchor.empty() ? "none" : anti.osGuidDeepAnchor.substr(0, 12))
              << " | CBS/WMI=" << (anti.osCbsWmiBirthAnchor.empty() ? "none" : anti.osCbsWmiBirthAnchor.substr(0, 12))
              << " | Prof=" << anti.osUserProfileCount
              << " | CleanerTamper=" << (anti.osPartialCleanerDetected ? ("YES:" + anti.osCleanerEvidence) : "NONE") << "\n"
              << "  Apex Predator 7.0   : DMA_Risk=" << anti.dmaRiskScore << "/100(YellowPCIe=" << anti.yellowBangPcieCount
              << ",USBSer=" << anti.usbSerialBridgeCount << "," << anti.dmaEvidence
              << ") | CloudPC=" << (anti.isCloudOrRemotePc ? ("YES:" + anti.cloudPcType) : "NO(LOCAL_CONSOLE)")
              << " | LoaderPaleo=" << anti.loaderPaleoScore << "/100(CacheEntries=" << anti.paleoTotalEntries
              << ",Wiped=" << (anti.paleoHistoryWiped ? "YES" : "NO") << "," << anti.loaderPaleoEvidence << ")\n"
              << "  Quantum Bus/Net 7.5 : CLFLUSH(p50=" << std::setprecision(0) << anti.clflushP50Cycles
              << "c p95=" << anti.clflushP99Cycles << "c ratio=" << std::setprecision(2) << anti.dmaBusJitterRatio
              << "x Snoop=" << (anti.dmaBusSnoopSuspected ? "YES" : "NO") << ") | Tripwire=" << anti.memTripwirePagesTripped
              << "/" << anti.memTripwirePagesArmed << " | Net=" << anti.netPhysicsSummary
              << " | RouterSil=" << (anti.routerSiliconHash.empty() ? "none" : anti.routerSiliconHash.substr(0, 12))
              << " | JA4T=" << (anti.ja4TransportHash.empty() ? "none" : anti.ja4TransportHash) << "\n"
              << "  Dual-Passport 8.0   : HumanDNA64=" << anti.humanBehavDigest
              << " | Maturity=" << std::setprecision(2) << anti.humanMotorMaturity
              << " | TremorNat=" << anti.humanMicroTremorNat
              << " | Ergo(Spd=" << anti.humanErgoMouseSpeed << ",DPI=" << anti.humanErgoDpi
              << ",KbdLayouts=" << anti.humanErgoKbdLayouts << ") [ZERO-PII]\n"
              << "  Joint Fabric 9.0    : RawInput=" << (anti.rawInputWindowActive ? "ON" : "OFF")
              << "(MousePkts=" << anti.rawMousePacketsCaptured << ",KeyTimings=" << anti.rawKeyTimingEventsCaptured
              << ",Handles=" << anti.rawMouseUniqueHandles << ") | HidDualInject=" << (anti.hidDualInjectionSuspected ? "YES" : "NO")
              << " | Tremor8-12Hz=" << std::setprecision(2) << anti.tremor8To12HzRatio
              << " | HidSync=" << anti.hidCrystalSyncHash << "\n"
              << "  Silicon Abyss 11.0  : D3D11_GPU_PUF=" << (anti.v11GpuComputeActive ? "ON" : "OFF")
              << "(Alu/Bank=" << std::setprecision(2) << anti.v11GpuAluBankRatio
              << ",Stride=" << anti.v11GpuStrideRatio << "," << anti.v11GpuComputePufHash.substr(0, 10)
              << ") | CorePing(SMT=" << std::setprecision(1) << anti.v11CoreSmtPingNs
              << "ns,Far=" << anti.v11CoreFarPingNs << "ns)\n"
              << "  Firmware & Bus 11.0 : SMBIOS_Struct=" << anti.v11SmbiosStructHash.substr(0, 10)
              << " | ACPI_FW=" << anti.v11AcpiFirmwareHash.substr(0, 10) << "(SSDT=" << anti.v11AcpiSsdtCount
              << ",TPM2=" << (anti.v11AcpiHasTpm2Table ? 1 : 0) << ") | TPM_Cap=" << anti.v11TpmCapVendorStr
              << "/" << anti.v11TpmCapFwVer << " | BT=" << (anti.v11BluetoothPresent ? anti.v11BluetoothRadioHash.substr(0, 10) : "none")
              << " | PCIeSub=" << anti.v11PcieSubsysCount << "/USBC=" << anti.v11UsbContainerCount
              << "/Drv=" << anti.v11FixedDriveCount << "\n"
              << "  OS Archaeology 11.0 : Dhcpv6DUID=" << anti.v11Dhcpv6DuidHash.substr(0, 10)
              << "(OOBE=" << anti.v11Dhcpv6DuidEpochSec << ",MacMatch=" << (anti.v11Dhcpv6DuidMacMatchLive ? 1 : 0)
              << ") | NetGrv=" << anti.v11NetGraveyardCount << " | DrvStore=" << anti.v11DriverStorePkgCount
              << " | CBS=" << anti.v11CbsPkgCount << " | BirthSkew=" << anti.v11DeviceBirthSkewDays
              << "d | Contra11=" << anti.v11ContradictionCount << "(" << anti.v11ContradictionSummary << ")\n"
              << "  Hardware Atlas 12.0 : ApiHooks=" << anti.v12ApisInlineHooked << "/" << anti.v12ApisChecked
              << "(" << anti.v12HookedApiNames << ") | BoardOEM=" << anti.v12DetectedBoardOem
              << "(Quirk=" << (anti.v12OemQuirkBenign ? "BENIGN" : "STD")
              << ",Conf=" << (anti.v12OemVendorConflict ? 1 : 0) << ") | SsdGram=" << anti.v12StorageGrammarDetails
              << " | NicOUI=" << (anti.v12NicOuiMismatch ? "SPLIT" : "OK")
              << " | Contra12=" << anti.v12ContradictionCount << "(" << anti.v12ContradictionSummary << ")\n"
              << "  Spoofer Verdict     : " << (anti.spooferDetected ? "SPOOFER DETECTED" : "CLEAN HARDWARE") << "\n"
              << "  TRUST SCORE         : " << sc.totalScore << "/100 -> " << kry::TierName(sc.tier)
              << " | ACTION=" << kry::ActionName(pol.action) << "\n";
    return 0;
}
