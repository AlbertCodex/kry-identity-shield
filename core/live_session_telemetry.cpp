#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "live_session_internal.hpp"
#include "ban_tracers.hpp"
#include "forensics_v5.hpp"
#include "deep_earth_v6.hpp"
#include "entangled_v10.hpp"
#include "atlas_v12.hpp"
#include "tpm_raw_quote.hpp"
#include "kry_crypto.hpp"
#include "silicon_anchors.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace kry::ls_detail {

void BuildInitialTelemetryPayload(
    const LiveSessionConfig& cfg,
    const AttestationStatus& att,
    const AntiSpooferReport& antiSpoof,
    uint64_t nonce,
    const std::string& nonceHex,
    const std::string& privacySalt,
    uint64_t physSeed,
    uint64_t reflexSeed,
    const std::vector<uint8_t>& vmBytes,
    bool gamePaired,
    uint32_t gamePid,
    const std::string& gameTok,
    LiveTelemetryState& st) {
    // 3. Multi-Disk, Multi-NIC, Multi-EDID Salted Hardware Vector Aggregation
    const std::string& scpsl = cfg.simScpslProfile;
    const bool scpslUsermode   = (scpsl == "usermode");
    const bool scpslMetamorph  = (scpsl == "metamorph");
    const bool scpslAcrozi     = (scpsl == "acrozismbios");
    const bool scpslByteKeep   = (scpsl == "bytecorum");
    const bool scpslByteReset  = (scpsl == "bytecorum_fullreset");
    const bool scpslChameleon  = (scpsl == "chameleon2");
    const bool scpslKernelAll  = (scpslMetamorph || scpslByteKeep || scpslByteReset || scpslChameleon);
    const bool privUefi        = (cfg.simPrivateBoss == "uefi");
    const bool privHv          = (cfg.simPrivateBoss == "hypervisor");
    const bool privDrx         = (cfg.simPrivateBoss == "drx");
    const bool privCleanHw     = (cfg.simPrivateBoss == "cleanhw");
    const bool hopBridge       = (cfg.sim2HopRole == "bridge");
    const bool hopEvader       = (cfg.sim2HopRole == "evader");
    const bool reidHardSpoof   = (cfg.simReIdProfile == "same_hardcore_ftpm_reset");
    const bool reidMidLeak     = (cfg.simReIdProfile == "same_midmatch_leak");
    const bool reidTwinCafe    = (cfg.simReIdProfile == "diff_twin_cafe");
    const bool reidSecondhand  = (cfg.simReIdProfile == "diff_secondhand_gpu");
    const bool v5ModStomp      = (cfg.simV5Profile == "module_stomp");
    const bool v5SleepObf      = (cfg.simV5Profile == "sleep_obf");
    const bool v5HashTamper    = (cfg.simV5Profile == "hashchain_tamper");
    const bool v5PhysReplay    = (cfg.simV5Profile == "active_silicon_replay");
    const bool v5SpoofDnaWave  = (cfg.simV5Profile == "spoofer_dna_wave");
    const bool v5BioSameHuman  = (cfg.simV5Profile == "bio_new_pc_same_human");
    const bool v5BioLearnerFp  = (cfg.simV5Profile == "bio_new_pc_learner_fp");
    const bool v5SprtSlowDrip  = (cfg.simV5Profile == "sprt_slow_drip");
    const bool v6EdidGfxSplit  = (cfg.simV6Profile == "edid_gfx_split");
    const bool v6NtObjFilter   = (cfg.simV6Profile == "ntobj_disk_filter");
    const bool v6FtpmNgcSplit  = (cfg.simV6Profile == "ftpm_vs_ngc_fossils");
    const bool v6MacLuidSplit  = (cfg.simV6Profile == "mac_luid_dhcp_split");
    const bool v6DeepReIdEvad  = (cfg.simV6Profile == "deepearth_reid_evader");
    const bool v65VmVmware     = (cfg.simV65Profile == "vm_vmware");
    const bool v65VmVbox       = (cfg.simV65Profile == "vm_virtualbox");
    const bool v65VmHyperV     = (cfg.simV65Profile == "vm_hyperv_guest");
    const bool v65VmKvmStealth = (cfg.simV65Profile == "vm_kvm_stealth_passthrough");
    const bool v65AnyVm        = (v65VmVmware || v65VmVbox || v65VmHyperV || v65VmKvmStealth);
    const bool v65Tier0SameOs  = (cfg.simV65Profile == "tier0_spoofer_same_os");
    const bool v65PartialClean = (cfg.simV65Profile == "tier0_partial_os_cleaner");
    const bool v7DmaXilinx     = (cfg.simV7Profile == "dma_xilinx_fpga");
    const bool v7DmaFlashed    = (cfg.simV7Profile == "dma_flashed_ft601_ghost");
    const bool v7CloudShadow   = (cfg.simV7Profile == "cloud_geforce_shadow");
    const bool v7CloudRdp      = (cfg.simV7Profile == "cloud_rdp_session");
    const bool v7LoaderGhost   = (cfg.simV7Profile == "loader_kdmapper_ghost");
    const bool v7PaleoWiped    = (cfg.simV7Profile == "loader_paleo_wiped");
    const bool v7FpArduino     = (cfg.simV7Profile == "fp_arduino_dev_only");
    const bool v7FpParsecLocal = (cfg.simV7Profile == "fp_parsec_local_monitor");
    const bool v7AnySim        = (!cfg.simV7Profile.empty());
    const bool v75TripwireHit  = (cfg.simV75Profile == "mem_tripwire_hit");
    const bool v75BusSnoop     = (cfg.simV75Profile == "dma_bus_snoop_shadow");
    const bool v75VpnBannedRtr = (cfg.simV75Profile == "vpn_underlay_banned_router");
    const bool v75CleanVpnFp   = (cfg.simV75Profile == "clean_vpn_new_router_fp");
    const bool v75AnySim       = (!cfg.simV75Profile.empty());
    const bool v8SmurfNewPc    = (cfg.simV8Profile == "smurf_new_pc");
    const bool v8BrotherSamePc = (cfg.simV8Profile == "brother_same_pc_fp");
    const bool v8BoosterTake   = (cfg.simV8Profile == "booster_takeover");
    const bool v8BannedNewPc   = (cfg.simV8Profile == "banned_human_new_pc");
    const bool v8BotMacro      = (cfg.simV8Profile == "bot_macro_farm");
    const bool v8NewLearnerFp  = (cfg.simV8Profile == "new_learner_fp");
    const bool v8FarmAlt       = (cfg.simV8Profile == "farm_op_alt1" || cfg.simV8Profile == "farm_op_alt2");
    const bool v9SelfBifurc    = (cfg.simV9Profile == "self_bifurcation_aimbot");
    const bool v9ProCombatFp   = (cfg.simV9Profile == "pro_combat_zero_fp");
    const bool v9HidDualInj    = (cfg.simV9Profile == "hid_kmbox_dual_inject");
    const bool v9LegitGpuUpg   = (cfg.simV9Profile == "hw_legit_gpu_upgrade");
    const bool v9ImpossTelep   = (cfg.simV9Profile == "hw_impossible_teleport");
    const bool v10EntReplay    = (cfg.simV10Profile == "entangle_replay_forgery");
    const bool v10RefBadSeed   = (cfg.simV10Profile == "reflex_replay_bad_seed");
    const bool v10RefTrigger   = (cfg.simV10Profile == "reflex_subhuman_triggerbot");
    const bool v10ChronosRage  = (cfg.simV10Profile == "chronos_round11_rage_toggle");
    const bool v10ChronosGrow  = (cfg.simV10Profile == "chronos_legit_skill_growth_fp");
    const bool v10FedCheater   = (cfg.simV10Profile == "federated_cross_studio_cheater");
    const bool v11Dhcpv6Spoof  = (cfg.simV11Profile == "dhcpv6_mac_spoof");
    const bool v11BirthSkew    = (cfg.simV11Profile == "device_birth_skew");
    const bool v11Os7WayClean  = (cfg.simV11Profile == "os_7way_cleaner");
    const bool v11Tier0Reinst  = (cfg.simV11Profile == "tier0_full_reinstall_reid");
    const bool v11TwinModelFp  = (cfg.simV11Profile == "twin_same_model_fp");
    const bool v11SecondGpuFp  = (cfg.simV11Profile == "secondhand_gpu_only_fp");
    const bool v11AnyDiffPc    = (v11Dhcpv6Spoof || v11BirthSkew || v11Os7WayClean || v11Tier0Reinst || v11TwinModelFp || v11SecondGpuFp);
    const bool v12ApiHook      = (cfg.simV12Profile == "api_inline_hook");
    const bool v12OemConflict  = (cfg.simV12Profile == "oem_subsys_conflict");
    const bool v12Tier1Blank   = (cfg.simV12Profile == "tier1_oem_blank_dmi");
    const bool v12SsdGrammar   = (cfg.simV12Profile == "ssd_grammar_fake");
    const bool v12SubtlePro    = (cfg.simV12Profile == "subtle_stealth_combo");
    const bool v12ZeroDayOod   = (cfg.simV12Profile == "zeroday_unseen_ood");
    const bool v12BenignQuirk  = (cfg.simV12Profile == "benign_gigabyte_quirk_fp");
    const bool v12BenignUpg    = (cfg.simV12Profile == "benign_upgrade_skew_fp");
    const bool v12AnyDiffPc    = (!cfg.simV12Profile.empty());
    // Brother on same PC shares KRYM hardware! Everyone else in v8 (plus separate-player v9/v10/v11/v12 sims) simulates a distinct PC/human!
    const bool v8DiffPcSim     = (v8SmurfNewPc || v8BoosterTake || v8BannedNewPc || v8BotMacro || v8NewLearnerFp || v8FarmAlt ||
                                  v9SelfBifurc || v9ProCombatFp || v9HidDualInj || v10EntReplay || v10RefBadSeed || v10RefTrigger || v10FedCheater || v11AnyDiffPc || v12AnyDiffPc);
    const bool v5CleanOtherPc  = (v5BioSameHuman || v5BioLearnerFp || v5SpoofDnaWave ||
                                  v6EdidGfxSplit || v6NtObjFilter || v6FtpmNgcSplit || v6MacLuidSplit ||
                                  v65AnyVm || v65Tier0SameOs || v65PartialClean || v7AnySim || v75AnySim || v8DiffPcSim);
    const bool reidDiffPc      = (reidTwinCafe || reidSecondhand || v5CleanOtherPc);

    std::string rawEk = (cfg.simInnocentTwinPc || hopEvader || reidDiffPc) ? ("OTHER_PLAYER_TPM_EK_" + cfg.account)
                      : ((scpslByteReset || privCleanHw || reidHardSpoof || reidMidLeak || v9ImpossTelep) ? ("FTPM_RESET_NEW_EK_" + cfg.account) : antiSpoof.tpmEkAnchorSha256);
    std::string rawUuid = (cfg.simPartialSpoof || v9ImpossTelep) ? "99999999-8888-7777-6666-555555555555"
                        : ((cfg.simInnocentTwinPc || reidDiffPc) ? ("aaaa1111-bbbb-2222-cccc-" + cfg.account.substr(0, 12))
                        : ((reidHardSpoof || reidMidLeak) ? ("dddd2222-eeee-3333-ffff-" + cfg.account.substr(0, 12))
                        : ((hopBridge || hopEvader) ? "bbbb2222-cccc-3333-dddd-444455556666"
                        : (privUefi ? "7a1b2c3d-4e5f-6789-abcd-112233445566"
                        : (privCleanHw ? "0a1b2c3d-4e5f-6789-abcd-ef0123456789"
                        : (scpslMetamorph ? "11112222-3333-4444-5555-666677778888"
                        : (scpslAcrozi ? "22223333-4444-5555-6666-777788889999"
                        : (scpslByteKeep ? "33334444-5555-6666-7777-888899990000"
                        : (scpslByteReset ? "44445555-6666-7777-8888-999900001111"
                        : (scpslChameleon ? "5e9a1c3f-7b2d-4e8a-9f12-3456789abcde" : att.fw.sysUuid))))))))));
    std::string rawWmiUuid = (cfg.simPartialSpoof || v9ImpossTelep || cfg.simInnocentTwinPc || reidDiffPc || reidHardSpoof || reidMidLeak ||
                              scpslKernelAll || scpslAcrozi || privUefi || privCleanHw || hopBridge || hopEvader)
                           ? rawUuid
                           : (scpslUsermode ? "12345678-9999-AAAA-BBBB-CCCCCCCCCCCC" : antiSpoof.wmiSysUuid);
    rawUuid = CanonAlnumUpper(rawUuid);
    rawWmiUuid = CanonAlnumUpper(rawWmiUuid);

    std::vector<std::string> diskList, wmiDiskList;
    for (const auto& d : antiSpoof.drives) {
        if (!d.ioctlSerial.empty()) diskList.push_back(CanonAlnumUpper(d.ioctlSerial));
        if (!d.wmiSerial.empty())   wmiDiskList.push_back(CanonAlnumUpper(d.wmiSerial));
    }
    std::sort(diskList.begin(), diskList.end());
    std::sort(wmiDiskList.begin(), wmiDiskList.end());
    auto joinVec = [](const std::vector<std::string>& v) {
        if (v.empty()) return std::string("none");
        std::string r;
        for (size_t i = 0; i < v.size(); ++i) { if (i) r += ","; r += v[i]; }
        return r;
    };
    std::string rawDisk = joinVec(diskList), rawWmiDisk = joinVec(wmiDiskList);
    if (cfg.simPartialSpoof || v9ImpossTelep) { rawDisk = "SPOOFED_NVME_ALL_774411"; rawWmiDisk = rawDisk; }
    else if (cfg.simInnocentTwinPc || reidDiffPc) { rawDisk = "INNOCENT_DISK_" + cfg.account; rawWmiDisk = rawDisk; }
    else if (reidHardSpoof || reidMidLeak) { rawDisk = "HARDCORE_SPOOF_NVME_" + cfg.account; rawWmiDisk = rawDisk; }
    else if (cfg.simSsdUpgradeOnly) { rawDisk = "LEGIT_SAMSUNG_990_PRO_NEW"; rawWmiDisk = rawDisk; }
    else if (scpslUsermode) { rawWmiDisk = "SECHEX_WMI_SPOOF_441122"; }
    else if (scpslMetamorph) { rawDisk = "METAMORPH_STORPORT_112233"; rawWmiDisk = rawDisk; }
    else if (scpslByteKeep) { rawDisk = "BYTECORUM_STORPORT_445566"; rawWmiDisk = rawDisk; }
    else if (scpslByteReset) { rawDisk = "BYTECORUM_RESET_778899"; rawWmiDisk = rawDisk; }
    else if (scpslChameleon) { rawDisk = "CHAMELEON_NVME_887711"; rawWmiDisk = rawDisk; }
    else if (privUefi) { rawDisk = "UEFI_SEEDED_NVME_1199"; rawWmiDisk = rawDisk; }
    else if (privCleanHw) { rawDisk = "SWAPPED_SAMSUNG_990_2026"; rawWmiDisk = rawDisk; }
    else if (hopBridge || hopEvader) { rawDisk = "BRIDGE_SHARED_NVME_2HOP_88"; rawWmiDisk = rawDisk; }

    std::vector<std::string> permMacs, currMacs;
    for (const auto& n : antiSpoof.nics) {
        std::string pm = n.permanentMac.empty() ? n.currentMac : n.permanentMac;
        if (!pm.empty()) permMacs.push_back(CanonAlnumUpper(pm));
        if (!n.currentMac.empty()) currMacs.push_back(CanonAlnumUpper(n.currentMac));
    }
    std::sort(permMacs.begin(), permMacs.end());
    std::sort(currMacs.begin(), currMacs.end());
    std::string rawPermMac = joinVec(permMacs), rawCurrMac = joinVec(currMacs);
    if (cfg.simPartialSpoof || v9ImpossTelep) { rawPermMac = "02DEADBEEF99"; rawCurrMac = rawPermMac; }
    else if (cfg.simInnocentTwinPc) { rawPermMac = "18C04D998811"; rawCurrMac = rawPermMac; }
    else if (reidTwinCafe) { rawPermMac = "18C04D998821"; rawCurrMac = rawPermMac; }
    else if (reidSecondhand) { rawPermMac = "18C04D998831"; rawCurrMac = rawPermMac; }
    else if (v5CleanOtherPc) { rawPermMac = "18C04D" + Sha256HexStr(cfg.account).substr(0, 6); rawCurrMac = rawPermMac; }
    else if (reidHardSpoof) { rawPermMac = "00E04C362299"; rawCurrMac = rawPermMac; }
    else if (reidMidLeak) { rawPermMac = "00E04C3633AA"; rawCurrMac = rawPermMac; }
    else if (scpslUsermode) { rawCurrMac = "025544332211"; }
    else if (scpslMetamorph) { rawPermMac = "021122334455"; rawCurrMac = rawPermMac; }
    else if (scpslByteKeep) { rawPermMac = "0266778899AA"; rawCurrMac = rawPermMac; }
    else if (scpslByteReset) { rawPermMac = "02BBCCDDEEFF"; rawCurrMac = rawPermMac; }
    else if (scpslChameleon) { rawPermMac = "18C04D556677"; rawCurrMac = rawPermMac; }
    else if (privUefi || privCleanHw) { rawPermMac = "00E04C361122"; rawCurrMac = rawPermMac; }
    else if (hopBridge || hopEvader) { rawPermMac = "18C04D778899"; rawCurrMac = rawPermMac; }

    std::vector<std::string> edidHashes;
    for (const auto& e : antiSpoof.edidAnchors) edidHashes.push_back(e.rawEdidSha256);
    std::sort(edidHashes.begin(), edidHashes.end());
    std::string rawEdid = (cfg.simInnocentTwinPc || hopEvader || reidDiffPc || reidHardSpoof || reidMidLeak) ? ("OTHER_MONITOR_EDID_" + cfg.account) : joinVec(edidHashes);
    std::string rawGw   = (cfg.simInnocentTwinPc || hopEvader || reidSecondhand || v5CleanOtherPc || reidHardSpoof || reidMidLeak) ? ("F4:11:22:33:44:" + cfg.account)
                        : ((scpslByteKeep || scpslByteReset) ? "F4:99:88:77:66:55" : antiSpoof.gatewayMac);
    std::string rawGhostUsb = (cfg.simInnocentTwinPc || hopEvader || reidDiffPc || reidHardSpoof || reidMidLeak) ? ("OTHER_GHOST_USB_" + cfg.account)
                            : ((scpslByteKeep || scpslByteReset || privCleanHw) ? "none" : antiSpoof.ghostUsbHistoryHash);
    std::string rawGpuSkew  = (cfg.simInnocentTwinPc || hopEvader || reidTwinCafe || v5CleanOtherPc || reidMidLeak) ? ("OTHER_GPU_SKEW_" + cfg.account)
                            : (cfg.simLegitGpuSwap ? "LEGIT_NEW_RTX5080_SKEW" : antiSpoof.gpuEuSkewHash);
    std::string rawDdc      = (cfg.simInnocentTwinPc || hopEvader || reidDiffPc || reidHardSpoof || reidMidLeak) ? ("OTHER_DDC_VB_" + cfg.account)
                            : ((!antiSpoof.ddcCapsHash.empty() || !antiSpoof.vblankQuartzSig.empty())
                                   ? (antiSpoof.ddcCapsHash + "|" + antiSpoof.vblankQuartzSig)
                                   : "none");
    std::string rawNvme     = (cfg.simInnocentTwinPc || hopEvader || reidDiffPc || reidHardSpoof || reidMidLeak) ? ("OTHER_NVME_" + cfg.account)
                            : ((scpslByteKeep || scpslByteReset || cfg.simSsdUpgradeOnly || privCleanHw) ? "FORMATTED_GPT_NVME_2026" : antiSpoof.nvmeGeomHash);
    std::string rawCpuTopo  = (cfg.simInnocentTwinPc || hopEvader || reidDiffPc || reidMidLeak) ? ("OTHER_CPUTOPO_" + cfg.account) : antiSpoof.cpuTopologyHash;
    std::string rawRoom     = (cfg.simInnocentTwinPc || hopEvader || reidSecondhand || v5CleanOtherPc || reidHardSpoof || reidMidLeak) ? ("OTHER_ROOM_" + cfg.account)
                            : ((!antiSpoof.btDeviceHash.empty() || !antiSpoof.wlanBssidAnchorHash.empty() || !antiSpoof.lanSsdpHash.empty())
                                   ? (antiSpoof.btDeviceHash + "|" + antiSpoof.wlanBssidAnchorHash + "|" + antiSpoof.lanSsdpHash)
                                   : "none");
    std::string rawUsbAudio = (!antiSpoof.usbTopologyHash.empty() || !antiSpoof.audioTopologyHash.empty())
                            ? (antiSpoof.usbTopologyHash + "|" + antiSpoof.audioTopologyHash)
                            : "none";
    std::string rawUsnLayout= (cfg.simInnocentTwinPc || hopEvader || reidDiffPc || reidHardSpoof || reidMidLeak) ? ("OTHER_USN_MFT_" + cfg.account)
                            : ((scpslByteKeep || scpslByteReset || cfg.simSsdUpgradeOnly || privCleanHw) ? "none" : antiSpoof.storageUsnLayoutHash);
    std::string rawLanArp   = (cfg.simInnocentTwinPc || hopEvader || reidSecondhand || v5CleanOtherPc || reidHardSpoof || reidMidLeak) ? ("OTHER_LAN_ARP_" + cfg.account)
                            : ((scpslByteKeep || scpslByteReset) ? "none" : antiSpoof.lanArpGraphHash);
    std::string rawIpv6Pfx  = (cfg.simInnocentTwinPc || hopEvader || reidSecondhand || v5CleanOtherPc || reidHardSpoof || reidMidLeak) ? ("OTHER_IPV6_PFX_" + cfg.account)
                            : ((scpslByteKeep || scpslByteReset) ? "none" : antiSpoof.ipv6PrefixHash);
    std::string rawAcpiSil  = (cfg.simInnocentTwinPc || hopEvader || reidSecondhand || v5CleanOtherPc || reidMidLeak) ? ("OTHER_ACPI_MCFG_" + cfg.account) : antiSpoof.acpiSilhouetteHash;
    std::string rawDispTim  = (cfg.simInnocentTwinPc || hopEvader || reidDiffPc || reidMidLeak) ? ("OTHER_DISP_TIM_" + cfg.account)
                            : (cfg.simLegitGpuSwap ? "LEGIT_NEW_GPU_DISP_TIMING" : antiSpoof.displayConfigHash);
    std::string rawUsbPort  = (cfg.simInnocentTwinPc || hopEvader || reidDiffPc || reidMidLeak) ? ("OTHER_USBPORT_" + cfg.account) : antiSpoof.usbPortGeometryHash;
    std::string rawUnderVpn = (cfg.simInnocentTwinPc || hopEvader || reidSecondhand || v5CleanOtherPc || reidHardSpoof || reidMidLeak) ? ("OTHER_LANTRUTH_" + cfg.account) : antiSpoof.physicalLanTruthHash;
    std::string rawPcr02    = (cfg.simInnocentTwinPc || hopEvader || reidDiffPc || reidHardSpoof || reidMidLeak) ? ("OTHER_PCR02_" + cfg.account) : antiSpoof.tpmPcr02FirmwareHash;
    std::string rawGpuCurve = (cfg.simInnocentTwinPc || hopEvader || reidTwinCafe || v5CleanOtherPc || reidMidLeak) ? ("OTHER_GPUCURVE_" + cfg.account)
                            : (cfg.simLegitGpuSwap ? "LEGIT_NEW_GPU_CURVE" : antiSpoof.gpuMultiCurveHash);

    std::string saltedEk       = PrivacyHashAnchor(privacySalt, "tpmEk", rawEk);
    std::string saltedPcr1     = PrivacyHashAnchor(privacySalt, "pcr1", antiSpoof.tcgPcr1BootHash);
    std::string saltedGw       = PrivacyHashAnchor(privacySalt, "gw", rawGw);
    std::string gpuFull        = (cfg.simLegitGpuSwap || v9LegitGpuUpg) ? "LEGIT_RTX5080_NEW_VBIOS"
                               : ((!antiSpoof.gpuAnchorHex.empty() || !antiSpoof.gpuVbiosString.empty())
                                   ? SanitizeTok(antiSpoof.gpuAnchorHex + "_" + antiSpoof.gpuVbiosString)
                                   : "none");
    std::string saltedGpu      = PrivacyHashAnchor(privacySalt, "gpu", gpuFull);
    std::string saltedEdid     = PrivacyHashAnchor(privacySalt, "edid", rawEdid);
    std::string saltedDisk     = PrivacyHashAnchor(privacySalt, "disk", rawDisk);
    std::string saltedMac      = PrivacyHashAnchor(privacySalt, "mac", rawPermMac);
    std::string saltedGhostUsb = PrivacyHashAnchor(privacySalt, "gusb", rawGhostUsb);
    std::string saltedGpuSkew  = PrivacyHashAnchor(privacySalt, "gskew", rawGpuSkew);
    std::string saltedDdc      = PrivacyHashAnchor(privacySalt, "ddcvb", rawDdc);
    std::string saltedNvme     = PrivacyHashAnchor(privacySalt, "nvme", rawNvme);
    std::string saltedCpuTopo  = PrivacyHashAnchor(privacySalt, "ctopo", rawCpuTopo);
    std::string saltedRoom     = PrivacyHashAnchor(privacySalt, "room", rawRoom);
    std::string saltedUsnLayout= PrivacyHashAnchor(privacySalt, "usnlay", rawUsnLayout);
    std::string saltedLanArp   = PrivacyHashAnchor(privacySalt, "arp", rawLanArp);
    std::string saltedIpv6Pfx  = PrivacyHashAnchor(privacySalt, "v6pfx", rawIpv6Pfx);
    std::string saltedAcpiSil  = PrivacyHashAnchor(privacySalt, "acpi", rawAcpiSil);
    std::string saltedDispTim  = PrivacyHashAnchor(privacySalt, "dispt", rawDispTim);
    std::string saltedUsbPort  = PrivacyHashAnchor(privacySalt, "usbport", rawUsbPort);
    std::string saltedUnderVpn = PrivacyHashAnchor(privacySalt, "vpnlan", rawUnderVpn);
    std::string saltedPcr02    = PrivacyHashAnchor(privacySalt, "pcr02", rawPcr02);
    std::string saltedGpuCurve = PrivacyHashAnchor(privacySalt, "gpucrv", rawGpuCurve);

    std::string dimmJoined;
    if (reidDiffPc || reidHardSpoof || reidMidLeak) {
        dimmJoined = "OTHER_DIMM_" + cfg.account;
    } else {
        for (const auto& d : antiSpoof.dimmSerials) dimmJoined += d + ";";
    }

    // Anti-Spoofing 4.0 Deep Identity & Device Ledger vectors (supports --sim-reid scenarios!)
    std::string rawPcieTopo  = (reidDiffPc || reidMidLeak) ? ("OTHER_PCIE_" + cfg.account) : antiSpoof.pcieTopoHash;
    std::string rawAcpiDir   = (reidSecondhand || v5CleanOtherPc || reidMidLeak) ? ("OTHER_ACPIDIR_" + cfg.account) : antiSpoof.acpiTableDirHash;
    std::string rawCpuMicro  = (reidSecondhand || v5CleanOtherPc) ? ("OTHER_CPUUARCH_" + cfg.account) : antiSpoof.cpuMicroArchHash;
    std::string rawHidFleet  = (reidDiffPc || reidMidLeak) ? ("OTHER_HIDFLEET_" + cfg.account) : antiSpoof.hidFleetHash;
    std::string rawAudioHw   = (reidDiffPc || reidMidLeak) ? ("OTHER_AUDIOHW_" + cfg.account) : antiSpoof.audioHardwareHash;
    std::string rawDispPhys  = (reidDiffPc || reidMidLeak) ? ("OTHER_DISPPHYS_" + cfg.account) : antiSpoof.displayPhysicalHash;
    std::string rawVolLayout = (reidDiffPc || reidHardSpoof || reidMidLeak) ? ("OTHER_VOL_" + cfg.account) : antiSpoof.volumeLayoutHash;
    std::string rawFontLoc   = (reidDiffPc || reidHardSpoof || reidMidLeak) ? ("OTHER_FONT_" + cfg.account) : antiSpoof.osLocaleFontHash;
    std::string rawPuf4      = (reidDiffPc || reidMidLeak) ? ("OTHER_PUF4_" + cfg.account) : antiSpoof.siliconPuf4CrystalHash;
    std::string rawBirthFossil = (reidDiffPc || reidHardSpoof || reidMidLeak) ? ("OTHER_FOSSIL_" + cfg.account) : antiSpoof.osBirthFossilHash;
    double effGpuPpm  = (reidDiffPc || reidMidLeak) ? (antiSpoof.gpuQpcPpmDrift + 820.0) : (reidHardSpoof ? (antiSpoof.gpuQpcPpmDrift + 12.0) : antiSpoof.gpuQpcPpmDrift);
    double effAudPpm  = (reidDiffPc || reidMidLeak) ? (antiSpoof.audioDspQpcPpm + 650.0) : (reidHardSpoof ? (antiSpoof.audioDspQpcPpm + 8.0) : antiSpoof.audioDspQpcPpm);
    double effVbPpm   = (reidDiffPc || reidMidLeak) ? (antiSpoof.vblankQpcPpm + 410.0) : (reidHardSpoof ? (antiSpoof.vblankQpcPpm + 5.0) : antiSpoof.vblankQpcPpm);
    double effSmtNs   = (reidDiffPc || reidMidLeak) ? (antiSpoof.cpuSmtNs + 18.0) : (reidHardSpoof ? (antiSpoof.cpuSmtNs + 0.6) : antiSpoof.cpuSmtNs);
    double effCcdNs   = (reidDiffPc || reidMidLeak) ? (antiSpoof.cpuCrossCcdNs + 29.0) : (reidHardSpoof ? (antiSpoof.cpuCrossCcdNs + 0.9) : antiSpoof.cpuCrossCcdNs);

    std::string devLedgerJoined;
    if (reidSecondhand) {
        // Innocent buyer who bought ONLY 1 secondhand banned GPU on a totally different PC!
        for (const auto& t : antiSpoof.uniqueDeviceLedgerTokens) {
            if (t.rfind("GPU_SIL:", 0) == 0) { devLedgerJoined = t; break; }
        }
        if (devLedgerJoined.empty()) devLedgerJoined = "GPU_SIL:1:secondhand00";
        devLedgerJoined += ",TPM_EK:1:cleanbuyer01,NVME_DISK:1:cleanbuyer02,NIC_PERM:1:cleanbuyer03,HID_FLEET:1:cleanbuyer04";
    } else if (reidTwinCafe) {
        devLedgerJoined = "TPM_EK:1:twincafe0001,GPU_SIL:1:twincafe0002,NVME_DISK:1:twincafe0003,NIC_PERM:1:twincafe0004,HID_FLEET:1:twincafe0005";
    } else if (v5CleanOtherPc) {
        devLedgerJoined = "TPM_EK:1:newpc_" + cfg.account.substr(0,6) + "1,GPU_SIL:1:newpc_" + cfg.account.substr(0,6) + "2,NVME_DISK:1:newpc_" + cfg.account.substr(0,6) + "3,NIC_PERM:1:newpc_" + cfg.account.substr(0,6) + "4";
    } else if (reidHardSpoof) {
        // Spoofed TPM/Disk/NIC, kept physical GPU_SIL, PCIE_TOPO, ACPI_DIR, PUF_4CRYS, HID_FLEET, AUD_HW!
        for (const auto& t : antiSpoof.uniqueDeviceLedgerTokens) {
            if (t.rfind("TPM_EK:", 0) == 0 || t.rfind("NVME_DISK:", 0) == 0 || t.rfind("NIC_PERM:", 0) == 0 || t.rfind("MON_EDID:", 0) == 0) continue;
            if (!devLedgerJoined.empty()) devLedgerJoined += ",";
            devLedgerJoined += t;
        }
        if (!devLedgerJoined.empty()) devLedgerJoined += ",";
        devLedgerJoined += "TPM_EK:1:spoofedftpm1,NVME_DISK:1:spoofednvme1,NIC_PERM:1:spoofednic01";
    } else if (reidMidLeak) {
        devLedgerJoined = "TPM_EK:1:masked000001,NVME_DISK:1:masked000002,NIC_PERM:1:masked000003";
    } else {
        for (size_t i = 0; i < antiSpoof.uniqueDeviceLedgerTokens.size() && i < 14; ++i) {
            if (i) devLedgerJoined += ",";
            devLedgerJoined += antiSpoof.uniqueDeviceLedgerTokens[i];
        }
    }
    if (devLedgerJoined.empty()) devLedgerJoined = "none";

    // 4. Sign nonce + saltedEk + saltedPcr1 using Hardware TPM 2.0 ECDSA P-256 key!
    std::string tpmPubHex, tpmSigHex;
    bool tpmHwBacked = false;
    std::string tpmChal = nonceHex + "|" + saltedEk + "|" + saltedPcr1;
    if (SignPayloadWithHardwareTpm(tpmChal, tpmPubHex, tpmSigHex, tpmHwBacked)) {
        std::cout << "[AGENT-LIVE] Hardware TPM ECDSA-P256 signed challenge (HW="
                  << (tpmHwBacked ? "YES_SILICON" : "SW") << ")\n";
    } else {
        std::cout << "[AGENT-LIVE] [!] TPM ECDSA sign unavailable.\n";
    }

    // 5. Execute Dynamic 3-Layer VM with live AmbientVectorProbe support
    st.midMatchSpoofActive = false;
    uint32_t effResetCnt = antiSpoof.tpmResetCount + ((scpslByteReset || privCleanHw) ? 1u : 0u);
    VmExecContext& vctx = st.vctx;
    vctx = VmExecContext{};
    vctx.sessionNonce = nonce;
    vctx.targetGamePid = gamePaired ? gamePid : GetCurrentProcessId();
    vctx.tpmResetCount = effResetCnt;
    vctx.tpmEkAnchor = saltedEk;
    vctx.gamePipeToken = gameTok;
    vctx.rotatedVectorValues = { saltedPcr1, saltedGw, saltedGpu, saltedEdid, saltedDisk, saltedMac };
    vctx.liveVectorProbe = [&st](uint8_t vid) -> std::string {
        if (st.midMatchSpoofActive && vid <= 5) {
            return "MIDMATCH_MUTATED_SPOOF"; // triggers rotated vector mismatch inside L3 VM!
        }
        return st.vctx.rotatedVectorValues[vid % 6u];
    };

    auto vmRes = ExecuteEphemeralVm(vmBytes, vctx);
    std::string sentProof = (cfg.simForgeProof || privDrx)
                                ? "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                                : vmRes.proofHex;

    std::cout << "[AGENT-LIVE] Dynamic 5-Layer VM | Cap=" << vmBytes.size() << "B | Ops="
              << vmRes.l0OpcodesRun << "/" << vmRes.l1OpcodesRun << "/" << vmRes.l2OpcodesRun
              << "/" << vmRes.l3OpcodesRun << "(+" << vmRes.cffDeadStates << "d)/" << vmRes.l4OpcodesRun
              << " | " << vmRes.mutationSignature << " | " << static_cast<int>(vmRes.execMicros) << "us"
              << " | Allow=" << vmRes.allowlistedHandles
              << " Scrut=" << vmRes.scrutinyHandles
              << " HighRisk=" << vmRes.foreignVmHandles << "\n";

    uint32_t seq = 1;
    int effHvRisk = (cfg.simHvRogue || privHv) ? 82 : att.hv.hvRiskScore;
    double effHvRatio = (cfg.simHvRogue || privHv) ? 11.40 : att.hv.crossCoreTscSpoofRatio;
    std::string effHvVendor = cfg.simHvRogue ? "StealthHV_Spoof" : (privHv ? "EPT_TSC_OFFSET_PrivHV" : SanitizeTok(att.hv.hvVendor));
    int effLegacyDrv = cfg.legacyOrCveDrivers + (cfg.simLegacyDriver ? 1 : 0) + (scpslMetamorph ? 1 : 0);
    int effTrust = cfg.localTrustScore;
    if (cfg.simLegacyDriver) effTrust = (std::min)(effTrust, 52);
    if (cfg.simSubnetTaint)  effTrust = (std::min)(effTrust, 48);
    if (cfg.simShadowWatch)  effTrust = (std::min)(effTrust, 54);
    if (scpslMetamorph)      effTrust = (std::min)(effTrust, 45);
    if (scpslAcrozi)         effTrust = (std::min)(effTrust, 58);
    if (scpslByteReset)      effTrust = (std::min)(effTrust, 66);

    std::string lowCat = cfg.simSubnetTaint ? "Network"
                       : (cfg.simShadowWatch ? "ShadowWatch(/24_soft)"
                       : (cfg.simLegacyDriver ? "Telemetry"
                       : (scpslMetamorph ? "Kernel_BYOVD_kdmapper"
                       : (scpslAcrozi ? "Boot_SecureBoot_OFF"
                       : (scpslByteReset ? "TPM_Fresh_Reset_No_EKCert" : cfg.lowestCategory)))));
    std::string remedTxt = cfg.simLegacyDriver ? "UNLOAD_LEGACY_DRIVER(pstrip64.sys)"
                         : (scpslMetamorph ? "UNLOAD_BYOVD_MAPPER(iqvw64e.sys_kdmapper)"
                         : (scpslAcrozi ? "ENABLE_SECURE_BOOT_UEFI(Acrozi_SmbiosChanger_EFI)"
                         : (scpslByteReset ? "QUARANTINE_FRESH_FTPM_RESET_OS" : cfg.remediationSummary)));

    std::string tracerDir = cfg.tracerSandboxDir.empty() ? GetDefaultTracerSandboxDir() : cfg.tracerSandboxDir;
    auto tracerScan = ScanAndHealBanTracers(tracerDir, !(v65Tier0SameOs || v11Tier0Reinst));
    if (v65Tier0SameOs || v11Tier0Reinst) {
        // Simulate Tier-0 spoofer + aggressive cleaner wiping all 14 local tracers!
        tracerScan.tracerFound = false;
        tracerScan.foundCount = 0;
        tracerScan.healedCount = 0;
        tracerScan.recoveredToken.clear();
    }
    if (tracerScan.tracerFound) {
        std::cout << "[AGENT-LIVE] [!] Surviving Post-Ban Tracers Detected: " << tracerScan.foundCount
                  << "/" << tracerScan.totalChannels << " (Self-Healed=" << tracerScan.healedCount
                  << " via DPAPI/TripleADS/CredVault)\n";
        std::cout.flush();
    }

    //Note: scpslChameleon tests pure cross-session Chameleon Drift WITHOUT local spoof flags!
    bool effNtSplit = (antiSpoof.ntApiSplitDetected || cfg.simNtSplitSpoof);
    bool effHiveAnom = antiSpoof.hiveGenealogyAnomaly;
    bool effVpnActive = (antiSpoof.vpnTunnelActive || cfg.simCleanVpn);
    bool localSpoofDetected = antiSpoof.spooferDetected || cfg.simPartialSpoof || cfg.simNtSplitSpoof ||
                              scpslMetamorph || scpslByteKeep || scpslByteReset || scpslAcrozi || scpslUsermode;
    std::string localSpoofWhy;
    if (antiSpoof.spooferDetected && !antiSpoof.mismatchReasons.empty()) {
        localSpoofWhy = antiSpoof.mismatchReasons[0];
    } else if (cfg.simNtSplitSpoof) {
        localSpoofWhy = "WINAPI_VS_NT_DIRECT_SPLIT";
    } else if (scpslMetamorph) {
        localSpoofWhy = "PCR1_POSTBOOT_PATCH+BYOVD_KDMAPPER_TRACE";
    } else if (scpslAcrozi) {
        localSpoofWhy = "UEFI_DXE_SMBIOS_PATCH+SECUREBOOT_OFF";
    } else if (scpslUsermode) {
        localSpoofWhy = "USERMODE_WMI_REGISTRY_SPOOF";
    } else if (scpslByteKeep || scpslByteReset) {
        localSpoofWhy = "KERNEL_STORPORT_NDIS_HOOK";
    } else if (cfg.simPartialSpoof) {
        localSpoofWhy = "PARTIAL_SPOOF_SIM";
    } else {
        localSpoofWhy = "none";
    }

    std::ostringstream tel;
    tel << "TELEMETRY account=" << SanitizeTok(cfg.account)
        << " seq=" << seq
        << " gamePid=" << (gamePaired ? gamePid : 0)
        << " selfCrc=" << std::hex << vmRes.selfDef.textCrc32 << std::dec
        << " tpmEk=" << saltedEk
        << " tpmPub=" << (tpmPubHex.empty() ? "none" : tpmPubHex)
        << " tpmSig=" << (tpmSigHex.empty() ? "none" : tpmSigHex)
        << " hvRisk=" << effHvRisk
        << " hvRatio=" << effHvRatio
        << " hvVendor=" << effHvVendor
        << " aggr=" << AggressivenessName(cfg.policy.level)
        << " trustScore=" << effTrust
        << " lowCat=" << SanitizeTok(lowCat)
        << " legacyDrv=" << effLegacyDrv
        << " shadyExe=" << cfg.shadyExeCount
        << " devTrust=" << cfg.worstDeviceTrust
        << " simSubnetTaint=" << (cfg.simSubnetTaint ? 1 : 0)
        << " tracerTok=" << (tracerScan.tracerFound ? SanitizeTok(tracerScan.recoveredToken) : "none")
        << " tracerFound=" << tracerScan.foundCount
        << " tracerHealed=" << tracerScan.healedCount
        << " remed=" << SanitizeTok(remedTxt)
        << " uuid=" << PrivacyHashAnchor(privacySalt, "uuid", rawUuid)
        << " wmiUuid=" << PrivacyHashAnchor(privacySalt, "uuid", rawWmiUuid)
        << " dimm=" << PrivacyHashAnchor(privacySalt, "dimm", dimmJoined)
        << " cpu=" << PrivacyHashAnchor(privacySalt, "cpu", std::to_string(antiSpoof.cpuidLeaf1Sig))
        << " gpu=" << saltedGpu
        << " disk=" << saltedDisk
        << " wmiDisk=" << PrivacyHashAnchor(privacySalt, "disk", rawWmiDisk)
        << " mac=" << saltedMac
        << " currMac=" << PrivacyHashAnchor(privacySalt, "mac", rawCurrMac)
        << " edid=" << saltedEdid
        << " gw=" << saltedGw
        << " usbaudio=" << PrivacyHashAnchor(privacySalt, "ua", rawUsbAudio)
        << " ghostUsb=" << saltedGhostUsb
        << " gpuSkew=" << saltedGpuSkew
        << " ddcVblank=" << saltedDdc
        << " nvmeGeom=" << saltedNvme
        << " cpuTopo=" << saltedCpuTopo
        << " roomRadio=" << saltedRoom
        << " usnLayout=" << saltedUsnLayout
        << " lanArp=" << saltedLanArp
        << " ipv6Pfx=" << saltedIpv6Pfx
        << " acpiSil=" << saltedAcpiSil
        << " dispTim=" << saltedDispTim
        << " usbPortGeo=" << saltedUsbPort
        << " underVpnLan=" << saltedUnderVpn
        << " pcr02=" << saltedPcr02
        << " gpuCurve=" << saltedGpuCurve
        << " puf4=" << PrivacyHashAnchor(privacySalt, "puf4", rawPuf4)
        << " birthFossil=" << PrivacyHashAnchor(privacySalt, "fossil", rawBirthFossil)
        << " pcieTopo=" << PrivacyHashAnchor(privacySalt, "pcie", rawPcieTopo)
        << " acpiDir=" << PrivacyHashAnchor(privacySalt, "acpidir", rawAcpiDir)
        << " cpuMicro=" << PrivacyHashAnchor(privacySalt, "cpuua", rawCpuMicro)
        << " hidFleet=" << PrivacyHashAnchor(privacySalt, "hidf", rawHidFleet)
        << " audioHw=" << PrivacyHashAnchor(privacySalt, "audhw", rawAudioHw)
        << " dispPhys=" << PrivacyHashAnchor(privacySalt, "dispph", rawDispPhys)
        << " volLay=" << PrivacyHashAnchor(privacySalt, "vollay", rawVolLayout)
        << " fontLoc=" << PrivacyHashAnchor(privacySalt, "fontl", rawFontLoc)
        << " pcieCnt=" << ((reidDiffPc || reidMidLeak) ? (antiSpoof.pcieSlotCount + 7) : antiSpoof.pcieSlotCount)
        << " acpiBytes=" << ((reidSecondhand || reidMidLeak) ? (antiSpoof.acpiDirTotalBytes + 4096) : antiSpoof.acpiDirTotalBytes)
        << " hidCnt=" << ((reidDiffPc || reidMidLeak) ? (antiSpoof.hidFleetCount + 5) : antiSpoof.hidFleetCount)
        << " audCnt=" << ((reidDiffPc || reidMidLeak) ? (antiSpoof.audioHwEndpointCount + 3) : antiSpoof.audioHwEndpointCount)
        << " ramMb=" << ((reidSecondhand || reidMidLeak) ? (antiSpoof.installedRamMb * 2) : antiSpoof.installedRamMb)
        << " diskGb=" << ((reidDiffPc || reidMidLeak) ? (antiSpoof.totalLogicalDiskGb + 512) : antiSpoof.totalLogicalDiskGb)
        << " smtNs=" << std::fixed << std::setprecision(1) << effSmtNs
        << " ccdNs=" << std::fixed << std::setprecision(1) << effCcdNs
        << " audPpm=" << std::fixed << std::setprecision(1) << effAudPpm
        << " vbPpm=" << std::fixed << std::setprecision(1) << effVbPpm
        << " devLedger=" << SanitizeTok(devLedgerJoined)
        << " setupApiWiped=" << (antiSpoof.setupApiWiped ? 1 : 0)
        << " winsatConf=" << ((antiSpoof.winsatHardwareConflict || antiSpoof.winsatCleanerWipe) ? 1 : 0)
        << " ntSplit=" << (effNtSplit ? 1 : 0)
        << " hiveAnom=" << (effHiveAnom ? 1 : 0)
        << " vpnOn=" << (effVpnActive ? 1 : 0)
        << " ppmDrift=" << std::fixed << std::setprecision(1) << effGpuPpm
        << " rawMice=" << antiSpoof.rawMouseDeviceCount
        << " ekPin=" << (antiSpoof.tpmEkCertCaPinned ? 1 : 0)
        << " smartHrs=" << antiSpoof.maxSmartHours
        << " tpmEmu=" << (antiSpoof.tpmEmulationSuspected ? 1 : 0)
        << " pebTamper=" << ((antiSpoof.pebUnlinkedModules > 0 || antiSpoof.erasedPeHeaders > 0) ? 1 : 0)
        << " acpiConf=" << (antiSpoof.acpiCrossConflict ? 1 : 0)
        << " laaMac=" << (antiSpoof.nicLaaPermSpoofed ? 1 : 0)
        << " lowEntUuid=" << (antiSpoof.smbiosLowEntropy ? 1 : 0)
        << " mountSplit=" << (antiSpoof.mountedDevicesMismatch ? 1 : 0)
        << " sysInfoSplit=" << (antiSpoof.ctrlSysInfoSplit ? 1 : 0)
        << " timerDrift=" << ((antiSpoof.qpcFreqHz > 0 && (antiSpoof.timerJitterRatio < 0.78 || antiSpoof.timerJitterRatio > 1.28)) ? 1 : 0)
        << " kernelTrace=" << antiSpoof.kernelSpoofTraceCount
        << " cleanerWipe=" << ((antiSpoof.cleanerWipeSuspected || antiSpoof.timelineAnomaly) ? 1 : 0)
        << " localSpoof=" << (localSpoofDetected ? 1 : 0)
        << " localSpoofWhy=" << SanitizeTok(localSpoofWhy)
        << " pcr1=" << saltedPcr1
        << " resetCnt=" << effResetCnt
        << " graph=" << PrivacyHashAnchor(privacySalt, "graph", antiSpoof.compositeHardwareGraphHash);

    // Anti-Spoofing 5.5: Raw TBS Binary TPMS_ATTEST Quote (0xFF544347 / 0x8018 / PCR0,1,2,7 + nonce)!
    auto rawQuote = BuildBinaryTpmsAttestQuote(nonceHex, antiSpoof.tpmPcr02FirmwareHash, saltedPcr1, antiSpoof.tpmPcr7SecBootHash);
    std::string qDigest = rawQuote.pcrDigestHex;
    std::string qPub    = rawQuote.pubKeyHex;
    std::string qSig    = rawQuote.sigHex;
    std::string qBlob   = rawQuote.tpmsAttestHex;
    std::string effDramHash = reidDiffPc ? ("DRAM_OTHER_" + cfg.account) : (antiSpoof.dramSiliconHash.empty() ? "none" : antiSpoof.dramSiliconHash);
    std::string effNvmeCurve= reidDiffPc ? ("NVME_OTHER_" + cfg.account) : (antiSpoof.nvmeCurveHash.empty() ? "none" : antiSpoof.nvmeCurveHash);
    effDramHash = SanitizeTok(effDramHash);
    effNvmeCurve = SanitizeTok(effNvmeCurve);
    auto actSil = ExecuteActiveSiliconChallenge(physSeed, effDramHash, effNvmeCurve);
    std::string sentPhysResp = v5PhysReplay ? "deadbeef0000111122223333" : actSil.responseHex;

    auto dna32 = BuildSpooferDnaVector44(antiSpoof, effLegacyDrv, effNtSplit, effHiveAnom);
    if (v5SpoofDnaWave) {
        std::fill(dna32.begin(), dna32.end(), 0.0f);
        dna32[9] = 1.0f; dna32[17] = 1.0f; dna32[19] = 1.0f; dna32[20] = 1.0f; dna32[22] = 1.0f; dna32[31] = 1.0f; dna32[28] = 0.62f; dna32[34] = 1.0f;
    } else if (v6EdidGfxSplit) {
        dna32[32] = 1.0f; dna32[33] = 1.0f; dna32[39] = 0.67f;
    } else if (v6NtObjFilter) {
        dna32[35] = 1.0f; dna32[38] = 1.0f; dna32[39] = 0.67f;
    }
    std::ostringstream dnaSs;
    dnaSs << std::fixed << std::setprecision(2);
    for (size_t i = 0; i < dna32.size(); ++i) { if (i) dnaSs << ","; dnaSs << dna32[i]; }

    // Anti-Spoofing 6.0 Deep-Earth 12 Anchors + 5-Way Contradiction Matrix
    auto deHash = [&](const std::string& realH, const char* dom) -> std::string {
        if (reidDiffPc) return PrivacyHashAnchor(privacySalt, dom, std::string("OTHER_DE_") + dom + "_" + cfg.account);
        return PrivacyHashAnchor(privacySalt, dom, realH.empty() ? "none" : realH);
    };
    int v6ContraCnt = antiSpoof.contradictionCount;
    std::string v6ContraStr = antiSpoof.contradictionSummary;
    auto pushV6Contra = [&](const char* tag) {
        v6ContraCnt++;
        if (v6ContraStr == "NONE" || v6ContraStr.empty()) v6ContraStr = tag;
        else v6ContraStr += std::string("+") + tag;
    };
    if (v6EdidGfxSplit) pushV6Contra("EDID_VS_GFXCONFIG_SPLIT");
    if (v6NtObjFilter)  pushV6Contra("NTOBJ_VS_WMI_DISK_FILTER");
    if (v6FtpmNgcSplit) pushV6Contra("FTPM_RESET_VS_NGC_MMDEV_FOSSILS");
    if (v6MacLuidSplit) pushV6Contra("NDIS_MAC_VS_LUID_DHCP");

    std::vector<float> effBio = antiSpoof.bioMotorVec24;
    if (effBio.size() != 24) effBio.assign(24, 0.45f);
    double effBioStab = antiSpoof.bioMotorStability;
    if (v5BioSameHuman) {
        // Brand-new $2000 PC (reidDiffPc=true!), SAME human motor biometrics with slight natural drift!
        for (size_t i = 0; i < 24; ++i) effBio[i] = (std::min)(0.98f, (std::max)(0.05f, effBio[i] + ((i % 2 == 0) ? 0.015f : -0.015f)));
        effBioStab = 0.91;
    } else if (v5BioLearnerFp) {
        // Brand-new PC learner: unstable motor pattern (bioStab=0.24) -> MUST NOT false-flag even if close!
        effBioStab = 0.24;
    } else if (reidDiffPc) {
        for (size_t i = 0; i < 24; ++i) effBio[i] = std::fmod(effBio[i] + 0.37f + 0.09f * static_cast<float>(i % 5), 0.85f) + 0.08f;
        effBioStab = 0.86;
    }
    std::ostringstream bioSs;
    bioSs << std::fixed << std::setprecision(3);
    for (size_t i = 0; i < 24; ++i) { if (i) bioSs << ","; bioSs << effBio[i]; }

    std::string curHashChain = Sha256HexStr("KRY_CHAIN0|" + nonceHex + "|" + sentProof).substr(0, 32);

    // Anti-Spoofing 6.5: Dedicated Guest VM Classifier + Immutable OS-Birth DNA (Scorched-OS)
    bool effGuestVm = antiSpoof.isGuestVm;
    int effVmConf = antiSpoof.guestVmConfidence;
    std::string effVmType = antiSpoof.guestVmType;
    std::string effVmEvid = antiSpoof.guestVmEvidence;
    if (v65VmVmware) {
        effGuestVm = true; effVmConf = 95; effVmType = "VMWARE"; effVmEvid = "CPUID_HV:VMwareVMware+PCI:VEN_15AD_VMware+NTDEV:vmhgfs";
    } else if (v65VmVbox) {
        effGuestVm = true; effVmConf = 95; effVmType = "VIRTUALBOX"; effVmEvid = "CPUID_HV:VBoxVBoxVBox+PCI:VEN_80EE_VBox+NTDEV:vboxguest";
    } else if (v65VmHyperV) {
        effGuestVm = true; effVmConf = 90; effVmType = "HYPERV_GUEST"; effVmEvid = "SMBIOS:HyperV_Guest_VirtualMachine+PCI:HyperV_SynthVideo";
    } else if (v65VmKvmStealth) {
        effGuestVm = true; effVmConf = 85; effVmType = "STEALTH_KVM_PASSTHROUGH"; effVmEvid = "STEALTH_TIMING:CPUID_OR_TSC_VMEXIT+STEALTH_DEFICIT:NO_PHYS_AUDIO_JACKS+STEALTH_DEFICIT:SPARSE_ACPI_NO_IOMMU";
    }

    auto osHash = [&](const std::string& realH, const char* dom) -> std::string {
        // Different PCs (cybercafe twin, secondhand GPU buyer, VM, clean alt) have their own Windows install!
        // ONLY tier0_spoofer_same_os masks 100% of hardware while keeping the SAME un-reinstalled Windows OS!
        if ((reidDiffPc || cfg.simInnocentTwinPc) && !v65Tier0SameOs) {
            return PrivacyHashAnchor(privacySalt, dom, std::string("OTHER_OS_") + dom + "_" + cfg.account);
        }
        return PrivacyHashAnchor(privacySalt, dom, realH.empty() ? "none" : realH);
    };
    bool effOsCleaner = antiSpoof.osPartialCleanerDetected || v65PartialClean;
    std::string effOsCleanerEvid = v65PartialClean ? "PARTIAL_CLEANER_MACHINEGUID_MUTATED_VS_ANCIENT_OS+TIMESTOMP_WINDOWS"
                                                   : (antiSpoof.osCleanerEvidence.empty() ? "NONE" : antiSpoof.osCleanerEvidence);

    // Anti-Spoofing 7.0 Apex Predator (Anti-DMA + Anti-CloudPC + Spoofer-Loader Paleontology)
    int effDmaRisk = antiSpoof.dmaRiskScore;
    std::string effDmaEvid = antiSpoof.dmaEvidence;
    if (v7DmaXilinx) {
        effDmaRisk = 85; effDmaEvid = "FPGA_PCIE:XILINX_VEN_10EE+USB3_DMA_FIFO:FTDI_FT601";
    } else if (v7DmaFlashed) {
        effDmaRisk = 95; effDmaEvid = "CLONED_PCIE_DUPLICATE_GHOST:VEN_8086_DEV_2725+USB3_DMA_FIFO:FTDI_FT601+CORRELATED_FT601_PLUS_YELLOWBANG_PCIE";
    } else if (v7FpArduino) {
        effDmaRisk = 0; effDmaEvid = "NONE(Benign_USB_Arduino_Only)";
    }

    bool effCloudPc = antiSpoof.isCloudOrRemotePc;
    int effCloudConf = antiSpoof.cloudPcConfidence;
    std::string effCloudType = antiSpoof.cloudPcType;
    std::string effCloudEvid = antiSpoof.cloudPcEvidence;
    if (v7CloudShadow) {
        effCloudPc = true; effCloudConf = 95; effCloudType = "SHADOW_PC"; effCloudEvid = "GPU_CLOUD:NVIDIA_GRID_L4+PROC:shadowrenderer.exe+VDD_ACTIVE:Shadow_Display";
    } else if (v7CloudRdp) {
        effCloudPc = true; effCloudConf = 95; effCloudType = "RDP_REMOTE"; effCloudEvid = "WIN32:SM_REMOTESESSION_ACTIVE+WTS:PROTOCOL_RDP";
    } else if (v7FpParsecLocal) {
        effCloudPc = false; effCloudConf = 0; effCloudType = "LOCAL_CONSOLE"; effCloudEvid = "NONE(Local_EDID_And_AudioJacks_Present)";
    }

    int effLoaderScore = antiSpoof.loaderPaleoScore;
    bool effPaleoWiped = antiSpoof.paleoHistoryWiped;
    std::string effLoaderEvid = antiSpoof.loaderPaleoEvidence;
    if (v7LoaderGhost) {
        effLoaderScore = 80; effLoaderEvid = "APPCOMPAT_STORE:kdmapper.exe(DELETED_GHOST)+USERASSIST_ROT13:amidewinx64.exe(DELETED_GHOST)";
    } else if (v7PaleoWiped) {
        effLoaderScore = 70; effPaleoWiped = true; effLoaderEvid = "PALEO_EXEC_HISTORY_WIPED(Mui=0,Compat=0,UserAssist=0)";
    }

    // Anti-Spoofing 7.5 Quantum Bus & Network Physics
    int effMemTrip = antiSpoof.memTripwirePagesTripped + (v75TripwireHit ? 2 : 0);
    bool effBusSnoop = antiSpoof.dmaBusSnoopSuspected || v75BusSnoop;
    double effBusJitter = v75BusSnoop ? 6.80 : antiSpoof.dmaBusJitterRatio;
    bool effVpnSplit = antiSpoof.vpnSplitRouteDetected || v75VpnBannedRtr || v75CleanVpnFp;
    uint32_t effTunMtu = (v75VpnBannedRtr || v75CleanVpnFp) ? 1420u : antiSpoof.lowestActiveTunnelMtu;
    // Different PCs get different routers UNLESS v75VpnBannedRtr (new PC behind active VPN on SAME banned home router!)
    std::string rawRouterSil = ((reidDiffPc || cfg.simInnocentTwinPc) && !v75VpnBannedRtr)
                                   ? ("OTHER_ROUTER_" + cfg.account)
                                   : (antiSpoof.routerSiliconHash.empty() ? "none" : antiSpoof.routerSiliconHash);
    std::string saltedRouterSil = PrivacyHashAnchor(privacySalt, "rtrsil", rawRouterSil);
    std::string saltedJa4 = PrivacyHashAnchor(privacySalt, "ja4t", antiSpoof.ja4TransportHash.empty() ? "none" : antiSpoof.ja4TransportHash);
    std::string saltedBus = PrivacyHashAnchor(privacySalt, "busp", antiSpoof.busPhysicsHash.empty() ? "none" : antiSpoof.busPhysicsHash);

    // Anti-Spoofing 8.0 Dual-Passport (KRYM <-> KRYH): 64-d Zero-PII Human Behavioral DNA
    std::vector<float> effH64 = antiSpoof.humanBehavVec64;
    if (effH64.size() != 64) effH64.assign(64, 0.50f);
    double effHMat = antiSpoof.humanMotorMaturity;
    if (v8SmurfNewPc || v8BannedNewPc || v8FarmAlt || v10FedCheater) {
        // SAME human moved to a brand-new PC: ergonomics [46..55] changed completely, motor [0..37] stays true with tiny natural drift!
        for (size_t i = 0; i < 38; ++i) {
            effH64[i] = (std::min)(0.96f, (std::max)(0.04f, effH64[i] + ((i % 2 == 0) ? 0.014f : -0.014f)));
        }
        for (size_t i = 46; i < 56; ++i) {
            effH64[i] = std::fmod(effH64[i] + 0.43f + 0.07f * static_cast<float>(i % 4), 0.80f) + 0.10f;
        }
        effHMat = 0.90;
        effH64[56] = 0.90f; effH64[58] = 0.78f; effH64[59] = 0.76f;
    } else if (v10ChronosGrow) {
        // Legitimate gradual skill improvement over weeks: slight smooth shift in speed/consistency, same core biomechanics -> 0% FP!
        for (size_t i = 0; i < 38; ++i) {
            effH64[i] = (std::min)(0.96f, (std::max)(0.04f, effH64[i] + ((i % 3 == 0) ? 0.025f : -0.015f)));
        }
        effHMat = 0.91;
    } else if (v10ChronosRage) {
        // Round-11 rage-toggle / sudden seat swap: sharp step-jump in motor kinematics while staying on same PC!
        for (size_t i = 0; i < 38; ++i) {
            effH64[i] = std::fmod(1.0f - effH64[i] + 0.29f * static_cast<float>((i % 4) + 1), 0.76f) + 0.12f;
        }
        effHMat = 0.92;
    } else if (v8BrotherSamePc) {
        // HARD NEGATIVE: Brother on the EXACT SAME PC! Identical ergonomics [38..55], COMPLETELY DIFFERENT motor [0..37]!
        for (size_t i = 0; i < 38; ++i) {
            effH64[i] = std::fmod(1.0f - effH64[i] + 0.27f * static_cast<float>((i % 3) + 1), 0.76f) + 0.12f;
        }
        effHMat = 0.88;
        effH64[56] = 0.88f; effH64[58] = 0.81f; effH64[59] = 0.79f;
    } else if (v8BoosterTake) {
        // Account Boosting / Takeover: completely different human sitting on same account from booster's PC!
        for (size_t i = 0; i < 56; ++i) {
            effH64[i] = std::fmod(1.0f - effH64[i] + 0.31f * static_cast<float>((i % 4) + 1), 0.76f) + 0.12f;
        }
        effHMat = 0.92;
        effH64[56] = 0.92f; effH64[58] = 0.77f; effH64[59] = 0.80f;
    } else if (v8BotMacro) {
        // Synthetic Bot / Macro Farm Operator: robotic straightness, zero overshoot, ZERO 8-12Hz micro-tremor!
        effH64[4] = 0.98f; effH64[6] = 0.01f; effH64[16] = 0.05f; effH64[22] = 0.01f;
        effH64[58] = 0.02f; effH64[59] = 0.05f; effH64[56] = 0.92f;
        effHMat = 0.92;
    } else if (v8NewLearnerFp) {
        // Brand-new PC learner: unstable motor maturity (0.28) -> MUST NOT trigger smurf or shadow-watch!
        effHMat = 0.28;
        effH64[56] = 0.28f; effH64[57] = 0.26f; effH64[63] = 0.28f;
    } else if (reidDiffPc) {
        // Other unrelated players have distinct motor biomechanics
        uint32_t accH = static_cast<uint32_t>(std::stoul(Sha256HexStr(cfg.account).substr(0, 8), nullptr, 16));
        for (size_t i = 0; i < 38; ++i) {
            float off = static_cast<float>(((accH >> (i % 24)) ^ (i * 37u)) % 72u) / 100.0f + 0.14f;
            effH64[i] = off;
        }
    }
    std::ostringstream h64Ss;
    h64Ss << std::fixed << std::setprecision(3);
    for (size_t i = 0; i < 64; ++i) { if (i) h64Ss << ","; h64Ss << effH64[i]; }

    // Anti-Spoofing 9.0 Joint Identity Fabric: Combat Window for Self-Kinematic Bifurcation + HID Crystal Dual-Inject
    std::vector<float> effC64 = effH64;
    if (v9ProCombatFp) {
        // Real Pro Player entering combat: higher velocity/accel, SAME wrist jerk/keystroke/tremor biomechanics -> 0% FP!
        effC64[0] = (std::min)(0.98f, effC64[0] + 0.12f);
        effC64[1] = (std::min)(0.98f, effC64[1] + 0.10f);
    } else if (v9SelfBifurc) {
        // Mid-match aimbot toggle or live mouse handover to a booster: combat kinematics diverge sharply from player's own ambient KRYH!
        for (size_t i = 0; i < 38; ++i) {
            effC64[i] = std::fmod(1.0f - effH64[i] + 0.31f * static_cast<float>((i % 4) + 1), 0.76f) + 0.12f;
        }
        effC64[56] = 0.92f;
    }
    std::ostringstream c64Ss;
    c64Ss << std::fixed << std::setprecision(3);
    for (size_t i = 0; i < 64; ++i) { if (i) c64Ss << ","; c64Ss << effC64[i]; }
    int effHidDual = (antiSpoof.hidDualInjectionSuspected || v9HidDualInj) ? 1 : 0;
    std::string effHidSync = antiSpoof.hidCrystalSyncHash.empty() ? "none" : antiSpoof.hidCrystalSyncHash;

    // Anti-Spoofing 10.0 Entangled Identity Physics: 32-d Machine Env Vector + Active Micro-Reflex Challenge!
    auto hwEnv32 = BuildMachineEnvVector32(antiSpoof);
    // Keep live HW ergonomics coupled to effH64[46..55] on genuine new-PC sims, UNLESS v10EntReplay (stolen KRYH forgery!)
    if (!v10EntReplay) {
        for (size_t i = 0; i < 10; ++i) hwEnv32[i] = effH64[46 + i];
        hwEnv32[11] = effH64[53];
        hwEnv32[12] = effH64[58];
        hwEnv32[13] = effHidDual ? 1.0f : 0.02f;
    } else {
        // Stolen/Replayed clean human KRYH injected onto a DIFFERENT physical PC -> ergonomics & VBlank violently contradict!
        for (size_t i = 0; i < 10; ++i) hwEnv32[i] = (std::min)(0.95f, (std::max)(0.05f, 1.0f - effH64[46 + i]));
        hwEnv32[11] = (std::min)(0.95f, (std::max)(0.05f, 1.0f - effH64[53]));
    }
    std::ostringstream hw32Ss;
    hw32Ss << std::fixed << std::setprecision(3);
    for (size_t i = 0; i < 32; ++i) { if (i) hw32Ss << ","; hw32Ss << hwEnv32[i]; }

    auto reflex = ExecuteActiveReflexChallenge(
        reflexSeed, effHidSync, antiSpoof.vblankMeasuredHz, antiSpoof.tremor8To12HzRatio,
        v10RefTrigger ? 42.0 : 0.0,
        v10RefTrigger ? 1.8  : 0.0);
    std::string sentReflexResp = v10RefBadSeed ? "bad_replayed_reflex_0000" : reflex.responseHex;

    // Anti-Spoofing 11.0 Silicon Abyss & OS Archaeology (12 Salted Stratum 0-3 Anchors + 7-Way Contradictions!)
    //   - v11Tier0Reinst: 100% of classic HWIDs + 100% of Windows OS DNA wiped (fresh Windows reinstall!),
    //     ONLY physical bare-metal Stratum 0/1/2 silicon/firmware/peripherals remain -> caught by KryReIdSiameseV11 (64-d)!
    //   - v11TwinModelFp: Identical retail motherboard/CPU/GPU model (shares SMBIOS struct + ACPI + CPU microcode + TPM vendor),
    //     but DIFFERENT physical silicon die, display colorimetry, BT radio, PCIe/USB containers, multi-drive & OS -> 0% FP!
    //   - v11SecondGpuFp: Innocent buyer bought ONLY the banned player's used RTX GPU (shares GPU Compute PUF only) -> 0% FP!
    auto v11HwHash = [&](const std::string& realH, const char* dom, bool keepOnTwin, bool keepOnSecondGpu) -> std::string {
        bool keep = (!reidDiffPc && !cfg.simInnocentTwinPc) || v11Tier0Reinst || (v11TwinModelFp && keepOnTwin) || (v11SecondGpuFp && keepOnSecondGpu);
        if (!keep) return PrivacyHashAnchor(privacySalt, dom, std::string("OTHER_V11_") + dom + "_" + cfg.account);
        return PrivacyHashAnchor(privacySalt, dom, realH.empty() ? "none" : realH);
    };
    auto v11OsHash = [&](const std::string& realH, const char* dom) -> std::string {
        // Fresh OS reinstall (v11Tier0Reinst) and different PCs get brand-new OS archaeology hashes!
        bool keep = (!reidDiffPc && !cfg.simInnocentTwinPc) || v65Tier0SameOs;
        if (!keep) return PrivacyHashAnchor(privacySalt, dom, std::string("OTHER_V11OS_") + dom + "_" + cfg.account);
        return PrivacyHashAnchor(privacySalt, dom, realH.empty() ? "none" : realH);
    };
    int v11ContraCnt = antiSpoof.v11ContradictionCount;
    std::string v11ContraStr = antiSpoof.v11ContradictionSummary;
    auto pushV11Contra = [&](const char* tag) {
        v11ContraCnt++;
        if (v11ContraStr == "NONE" || v11ContraStr.empty()) v11ContraStr = tag;
        else v11ContraStr += std::string("+") + tag;
    };
    if (v11Dhcpv6Spoof) pushV11Contra("DHCPV6_DUID_MAC_SPOOF");
    if (v11BirthSkew)   pushV11Contra("DEVICE_BIRTH_TEMPORAL_SKEW");
    if (v11Os7WayClean) pushV11Contra("OS_7WAY_CHRONOLOGY_IMPOSSIBLE");

    // Anti-Spoofing 12.0 Hardware Atlas & KryTitanSpoofNetV12 (96-d)
    auto titan96 = BuildTitanFeatureVec96(antiSpoof, att, effLegacyDrv, effNtSplit, effHiveAnom);
    int v12ContraCnt = antiSpoof.v12ContradictionCount;
    std::string v12ContraStr = antiSpoof.v12ContradictionSummary;
    auto pushV12Contra = [&](const char* tag) {
        v12ContraCnt++;
        if (v12ContraStr == "NONE" || v12ContraStr.empty()) v12ContraStr = tag;
        else v12ContraStr += std::string("+") + tag;
    };
    if (v12ApiHook) {
        pushV12Contra("RING3_HWID_API_INLINE_HOOK:GetSystemFirmwareTable+DeviceIoControl");
        titan96[30] = 1.0f; titan96[31] = 1.0f; titan96[92] = 0.67f;
    } else if (v12OemConflict) {
        pushV12Contra("OEM_SUBSYS_VS_SMBIOS_CONFLICT(Gigabyte!=ASUS)");
        titan96[3] = 1.0f; titan96[8] = 1.0f; titan96[92] = 0.67f;
    } else if (v12Tier1Blank) {
        pushV12Contra("TIER1_OEM_BLANK_DMI_SPOOF(Dell)");
        titan96[4] = 1.0f; titan96[0] = 1.0f; titan96[92] = 0.67f;
    } else if (v12SsdGrammar) {
        pushV12Contra("STORAGE_VENDOR_GRAMMAR_VIOLATION");
        titan96[22] = 1.0f; titan96[21] = 1.0f; titan96[92] = 0.67f;
    } else if (v12SubtlePro) {
        // Pure ML test: NO explicit C++ contradiction flag -> KryTitanSpoofNetV12 catches 2 subtle cross-subsystem leaks!
        titan96[27] = 1.0f; titan96[51] = 1.0f; titan96[91] = 0.67f;
    } else if (v12ZeroDayOod) {
        // Pure Unseen Zero-Day MAE-OOD test: NO explicit C++ flag, unseen combination of 4 subsystems!
        titan96[10] = 1.0f; titan96[19] = 1.0f; titan96[34] = 1.0f; titan96[83] = 1.0f;
    } else if (v12BenignQuirk) {
        // Real-world Gigabyte/MSI/ASRock DIY SMBIOS quirk + Win11 VBS + WireGuard VPN -> MUST ALLOW TIER-1 (0% FP!)
        titan96[5] = 0.5f; titan96[73] = 1.0f; titan96[29] = 0.5f;
    } else if (v12BenignUpg) {
        // Real-world legitimate GPU/SSD upgrade 420 days after buying motherboard -> high birth skew, 0 contradictions -> ALLOW!
        titan96[50] = 0.95f; titan96[58] = 0.85f;
    }
    std::ostringstream t96Ss;
    t96Ss << std::fixed << std::setprecision(3);
    for (size_t i = 0; i < 96; ++i) { if (i) t96Ss << ","; t96Ss << titan96[i]; }

    tel << " dramHash=" << SanitizeTok(effDramHash)
        << " nvmeCurve=" << SanitizeTok(effNvmeCurve)
        << " physResp=" << SanitizeTok(sentPhysResp)
        << " tpmQuoteDig=" << (qDigest.empty() ? "none" : qDigest)
        << " tpmsAttest=" << (qBlob.empty() ? "none" : qBlob)
        << " tpmTbsHw=" << (rawQuote.hardwareTbsBacked ? 1 : 0)
        << " tpmQuotePub=" << (qPub.empty() ? "none" : qPub)
        << " tpmQuoteSig=" << (qSig.empty() ? "none" : qSig)
        << " dna32=" << dnaSs.str()
        << " bio24=" << bioSs.str()
        << " bioStab=" << std::fixed << std::setprecision(2) << effBioStab
        << " hChain=" << curHashChain
        << " modStomp=" << (antiSpoof.moduleStompTampered > 0 ? 1 : 0)
        << " sleepObf=" << antiSpoof.sleepObfSuspects
        << " deGpuVf=" << deHash(antiSpoof.gpuVfSiliconHash, "degpu")
        << " deCpuHyb=" << deHash(antiSpoof.cpuHybridSiliconHash, "decpu")
        << " deAudJk=" << deHash(antiSpoof.audioDeepJackHash, "deaud")
        << " deGfxCfg=" << deHash(antiSpoof.gfxConfigHash, "degfx")
        << " deMmDev=" << deHash(antiSpoof.mmDevicesFossilHash, "demmd")
        << " deHome=" << deHash(antiSpoof.homeEcosystemHash, "dehom")
        << " deUefi=" << deHash(antiSpoof.uefiBootDbxHash, "deuef")
        << " deCert=" << deHash(antiSpoof.certNgcHash, "decrt")
        << " dePwr=" << deHash(antiSpoof.powerAcpiWakeHash, "depwr")
        << " deNtObj=" << deHash(antiSpoof.ntObjectNamespaceHash, "dento")
        << " deDhcp=" << deHash(antiSpoof.dhcpLeaseHash, "dedhc")
        << " v6ContraCnt=" << v6ContraCnt
        << " v6Contra=" << SanitizeTok(v6ContraStr)
        << " guestVm=" << (effGuestVm ? 1 : 0)
        << " vmType=" << SanitizeTok(effVmType)
        << " vmConf=" << effVmConf
        << " vmEvid=" << SanitizeTok(effVmEvid)
        << " osSid=" << osHash(antiSpoof.osMachineSidAnchor, "ossid")
        << " osDirBirth=" << osHash(antiSpoof.osDirBirth100nsAnchor, "osdir")
        << " osGuidDeep=" << osHash(antiSpoof.osGuidDeepAnchor, "osgid")
        << " osCbsWmi=" << osHash(antiSpoof.osCbsWmiBirthAnchor, "oscbs")
        << " osProfBirth=" << osHash(antiSpoof.osProfileBirthAnchor, "osprf")
        << " osCleaner=" << (effOsCleaner ? 1 : 0)
        << " osCleanerEvid=" << SanitizeTok(effOsCleanerEvid)
        << " dmaRisk=" << effDmaRisk
        << " dmaEvid=" << SanitizeTok(effDmaEvid)
        << " cloudPc=" << (effCloudPc ? 1 : 0)
        << " cloudType=" << SanitizeTok(effCloudType)
        << " cloudConf=" << effCloudConf
        << " cloudEvid=" << SanitizeTok(effCloudEvid)
        << " loaderScore=" << effLoaderScore
        << " paleoWiped=" << (effPaleoWiped ? 1 : 0)
        << " loaderEvid=" << SanitizeTok(effLoaderEvid)
        << " memTrip=" << effMemTrip
        << " busSnoop=" << (effBusSnoop ? 1 : 0)
        << " busJitter=" << std::fixed << std::setprecision(2) << effBusJitter
        << " vpnSplit=" << (effVpnSplit ? 1 : 0)
        << " tunMtu=" << effTunMtu
        << " routerSil=" << saltedRouterSil
        << " ja4Trans=" << saltedJa4
        << " busPhys=" << saltedBus
        << " hMat=" << std::fixed << std::setprecision(2) << effHMat
        << " behav64=" << h64Ss.str()
        << " combat64=" << c64Ss.str()
        << " hidDual=" << effHidDual
        << " hidSync=" << SanitizeTok(effHidSync)
        << " hwEnv32=" << hw32Ss.str()
        << " reflexMed=" << std::fixed << std::setprecision(1) << reflex.reflexMedMs
        << " reflexStd=" << std::fixed << std::setprecision(1) << reflex.reflexStdMs
        << " reflexResp=" << SanitizeTok(sentReflexResp)
        << " v11GpuPuf=" << v11HwHash(antiSpoof.v11GpuComputePufHash, "v11gpu", false, true)
        << " v11CpuMcu=" << v11HwHash(antiSpoof.v11CpuMicrocodeArchHash, "v11cpu", true, false)
        << " v11CoreMtx=" << v11HwHash(antiSpoof.v11CoreMatrixHash, "v11cmtx", false, false)
        << " v11SmbStr=" << v11HwHash(antiSpoof.v11SmbiosStructHash, "v11smb", true, false)
        << " v11AcpiFw=" << v11HwHash(antiSpoof.v11AcpiFirmwareHash, "v11acpi", true, false)
        << " v11TpmCap=" << v11HwHash(antiSpoof.v11TpmCapHash, "v11tpmc", true, false)
        << " v11DispCol=" << v11HwHash(antiSpoof.v11DisplayColorimetryHash, "v11dcol", false, false)
        << " v11BtRad=" << v11HwHash(antiSpoof.v11BluetoothRadioHash, "v11bth", false, false)
        << " v11PcieSub=" << v11HwHash(antiSpoof.v11PcieSubsysLocHash, "v11psub", false, false)
        << " v11MultiDrv=" << v11HwHash(antiSpoof.v11MultiDriveGeomHash, "v11mdrv", false, false)
        << " v11Duid=" << v11OsHash(antiSpoof.v11Dhcpv6DuidHash, "v11duid")
        << " v11NetGrv=" << v11OsHash(antiSpoof.v11NetGraveyardHash, "v11ngrv")
        << " v11DrvStr=" << v11OsHash(antiSpoof.v11DriverStoreFossilHash, "v11drvs")
        << " v11CbsSrv=" << v11OsHash(antiSpoof.v11CbsServicingHash, "v11cbss")
        << " v11ContraCnt=" << v11ContraCnt
        << " v11Contra=" << SanitizeTok(v11ContraStr)
        << " v12BoardOem=" << SanitizeTok(antiSpoof.v12DetectedBoardOem)
        << " v12ContraCnt=" << v12ContraCnt
        << " v12Contra=" << SanitizeTok(v12ContraStr)
        << " titan96=" << t96Ss.str()
        << " vmProof=" << SanitizeTok(sentProof);

    std::string telPayload = tel.str();

    st.telPayload     = tel.str();
    st.tracerDir      = tracerDir;
    st.localSpoofWhy  = localSpoofWhy;
    st.effCloudEvid   = effCloudEvid;
    st.effCloudConf   = effCloudConf;
    st.effVmEvid      = effVmEvid;
    st.effVmConf      = effVmConf;
    st.effDramHash    = effDramHash;
    st.effNvmeCurve   = effNvmeCurve;
    st.curHashChain   = curHashChain;
    st.seq            = seq;
    st.effResetCnt    = effResetCnt;
    st.effLegacyDrv   = effLegacyDrv;
    st.effGpuPpm      = effGpuPpm;
    st.effAudPpm      = effAudPpm;
    st.effVbPpm       = effVbPpm;
    st.effSmtNs       = effSmtNs;
    st.effCcdNs       = effCcdNs;
    st.reidMidLeak    = reidMidLeak;
    st.v5ModStomp     = v5ModStomp;
    st.v5SleepObf     = v5SleepObf;
    st.v5HashTamper   = v5HashTamper;
    st.v5PhysReplay   = v5PhysReplay;
    st.v5SprtSlowDrip = v5SprtSlowDrip;
}

} // namespace kry::ls_detail
