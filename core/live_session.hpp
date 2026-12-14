#pragma once
#include "../include/kry_protocol.hpp"
#include <string>

namespace kry {

struct LiveSessionConfig {
    std::string host = "127.0.0.1";
    int         port = 47777;
    std::string account = "Player1";
    std::string adminToken;
    int         seconds = 8;
    bool        consent = false;
    bool        simPartialSpoof = false;    // Spoofs all disks/UUID/MAC, keeps real TPM/EDID/Gateway
    bool        simInnocentTwinPc = false;  // Different person with identical commodity CPU/GPU/RAM/PCR1
    bool        simForgeProof = false;      // Negative test: sends forged 64-hex vmProof
    bool        simMidMatchRotSpoof = false;// Negative test: toggles spoofer mid-match -> caught by L3 AmbientVectorProbe
    bool        simHvRogue = false;         // Negative test: simulates Ring -1 cross-core TSC spoof desync
    bool        simLegacyDriver = false;    // Simulates ancient signed Ring-0 driver (pstrip64.sys) -> NO BAN, remediation gate
    bool        simSubnetTaint = false;     // Simulates dirty/VPN IP & tainted /24 subnet -> asymmetric score drop, NO BAN
    bool        simLegitGpuSwap = false;    // Negative FP test: legitimate user upgraded GPU + monitor mode -> MUST ALLOW
    bool        simSsdUpgradeOnly = false;  // Negative FP test: legitimate user replaced SSD + clean OS -> MUST ALLOW
    bool        simBenignUsbHotplug = false;// Negative FP test: plugs USB mouse/headset mid-match -> ML stays ALLOW
    bool        simMidMatchMlSpoofer= false;// Positive ML test: clean launch, then loads spoofer+MAC/WMI drift mid-match
    bool        simNtSplitSpoof     = false;// Simulates WinAPI RegQueryValueExW hook diverging from direct NtQueryValueKey
    bool        simCleanVpn         = false;// Negative FP test: active WireGuard/WARP VPN tunnel on clean player -> MUST ALLOW
    bool        simShadowWatch      = false;// Simulates soft anomaly -> server sets watchMode=1 -> elevated background interrogation
    std::string simScpslProfile;            // 2026 SCP:SL spoofer profile: usermode | metamorph | acrozismbios | bytecorum | bytecorum_fullreset | chameleon2
    std::string simPrivateBoss;             // 4-Class Private Boss simulation: uefi | hypervisor | drx | cleanhw
    std::string simAimProfile;              // Behavioral AimGuard simulation: pro | dma_kmbox | aimbot | wallhack_ghost | ws_trap
    std::string sim2HopRole;                // 2-Hop / 3-Hop Hardware Graph test: bridge | bridge2 | evader
    std::string simRing0Profile;            // Ring-0 X-Ray live simulation: clean | kdmapper | irp_hook | ob_strip | byovd_soft | dma_pcie | hv_ring1
    std::string simUserFirst30;             // User-First 3.0 pure Ring-3 test: clean | etw_blind | hydra_ring0_reader | ai_yolo_gpu | rop_spoof | fossil_cleaner | zeroday_ood_combo | blender_fp | arduino_dev_fp
    std::string simReIdProfile;             // Global Siamese Re-ID 4.0 test: same_hardcore_ftpm_reset | same_midmatch_leak | diff_twin_cafe | diff_secondhand_gpu
    std::string simV5Profile;               // Anti-Spoofing 5.0 test: module_stomp | sleep_obf | hashchain_tamper | active_silicon_replay | spoofer_dna_wave | bio_new_pc_same_human | bio_new_pc_learner_fp | gnn_5hop_farm | sprt_slow_drip
    std::string simV6Profile;               // Anti-Spoofing 6.0 Deep-Earth test: edid_gfx_split | ntobj_disk_filter | ftpm_vs_ngc_fossils | mac_luid_dhcp_split | deepearth_reid_evader
    std::string simV65Profile;              // Anti-Spoofing 6.5 VM & Scorched-OS test: vm_vmware | vm_virtualbox | vm_hyperv_guest | vm_kvm_stealth_passthrough | tier0_spoofer_same_os | tier0_partial_os_cleaner
    std::string simV7Profile;               // Anti-Spoofing 7.0 Apex Predator test: dma_xilinx_fpga | dma_flashed_ft601_ghost | cloud_geforce_shadow | cloud_rdp_session | loader_kdmapper_ghost | loader_paleo_wiped | fp_arduino_dev_only | fp_parsec_local_monitor
    std::string simV75Profile;              // Anti-Spoofing 7.5 Quantum Bus & Net Physics test: mem_tripwire_hit | dma_bus_snoop_shadow | vpn_underlay_banned_router | clean_vpn_new_router_fp
    std::string simV8Profile;               // Anti-Spoofing 8.0 Dual-Passport (KRYM<->KRYH) test: smurf_new_pc | brother_same_pc_fp | booster_takeover | banned_human_new_pc | bot_macro_farm | new_learner_fp | farm_op_alt1 | farm_op_alt2
    std::string simV9Profile;               // Anti-Spoofing 9.0 Joint Identity Fabric test: self_bifurcation_aimbot | pro_combat_zero_fp | hid_kmbox_dual_inject | hw_legit_gpu_upgrade | hw_impossible_teleport
    std::string simV10Profile;              // Anti-Spoofing 10.0 Entangled Physics test: entangle_replay_forgery | reflex_replay_bad_seed | reflex_subhuman_triggerbot | chronos_round11_rage_toggle | chronos_legit_skill_growth_fp | federated_cross_studio_cheater
    std::string simV11Profile;              // Anti-Spoofing 11.0 Silicon Abyss & OS Archaeology test: dhcpv6_mac_spoof | device_birth_skew | os_7way_cleaner | tier0_full_reinstall_reid | twin_same_model_fp | secondhand_gpu_only_fp
    std::string simV12Profile;              // Anti-Spoofing 12.0 Hardware Atlas & Titan V12 test: api_inline_hook | oem_subsys_conflict | tier1_oem_blank_dmi | ssd_grammar_fake | subtle_stealth_combo | zeroday_unseen_ood | benign_gigabyte_quirk_fp | benign_upgrade_skew_fp
    bool        liveEtwBlinded = false;
    double      liveExtGpuPct = 0.0;
    int         liveHidComBridges = 0;
    int         liveRopViolations = 0;
    int         liveHydraHits = 0;
    AggressivenessPolicy policy{};
    int         localTrustScore = 100;
    int         worstDeviceTrust = 100;
    int         legacyOrCveDrivers = 0;
    int         shadyExeCount = 0;
    std::string lowestCategory = "ALL";
    std::string remediationSummary = "none";
    std::string tracerSandboxDir; // Empty -> executableDir\tracer_sandbox
    std::string incidentLogDir;   // Optional directory for local appeal receipt JSONs on false-positive warnings
};

int RunLiveSession(const LiveSessionConfig& cfg,
                   const AttestationStatus& att,
                   const AntiSpooferReport& antiSpoof);

bool SendServerShutdown(const std::string& host, int port, const std::string& adminToken);
bool SendServerFlushBanWave(const std::string& host, int port, const std::string& adminToken);

} // namespace kry
