#pragma once
/*
 * KRY Identity Shield 1.0 — Commercial C-ABI SDK (KRY_AntiSpoof.dll)
 * ------------------------------------------------------------------
 * Pure User-Mode (Ring-3, No Kernel Driver, No Admin Rights, Zero BSOD Risk)
 * Hardware Identity, Anti-Spoofing, Dual-Passport & Anti-Abuse Platform for:
 *   1) Anti-Cheat Companion (pairs with Free EAC / BattlEye / custom AC to close HWID-ban evasion & smurfing)
 *   2) B2B Desktop SaaS / AI / Cloud-Gaming Apps (blocks multi-account free-trial & promo credit farms)
 *
 * Zero-PII by Design: All raw hardware identifiers are salted HMAC-SHA256 hashed
 * on the client before transmission.
 */

#include <stdint.h>

#define KRY_SHIELD_PRODUCT_NAME   "KRY Identity Shield"
#define KRY_SHIELD_VERSION_MAJOR  1
#define KRY_SHIELD_VERSION_MINOR  0
#define KRY_SHIELD_VERSION_PATCH  0
#define KRY_SHIELD_VERSION_STRING "1.0.0"
#define KRY_SHIELD_VERSION_PACKED ((KRY_SHIELD_VERSION_MAJOR << 16) | (KRY_SHIELD_VERSION_MINOR << 8) | KRY_SHIELD_VERSION_PATCH)

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32)
  #if defined(KRY_ANTISPOOF_EXPORTS)
    #define KRY_AS_API __declspec(dllexport)
  #else
    #define KRY_AS_API __declspec(dllimport)
  #endif
#else
  #define KRY_AS_API
#endif

typedef enum KryAsPreset {
    KRY_AS_RELAXED     = 0,
    KRY_AS_BALANCED    = 1,
    KRY_AS_COMPETITIVE = 2,
    KRY_AS_HARDCORE    = 3
} KryAsPreset;

typedef enum KryAsDecision {
    KRY_DECISION_ALLOW                = 0,
    KRY_DECISION_SHADOW_WATCH         = 1, // Soft suspicion (e.g. BioReID / subnet) — NEVER auto-bans
    KRY_DECISION_GATE_REMEDIATE       = 2, // Ask user to unload vulnerable driver / conflicting tool
    KRY_DECISION_GATE_DISABLE_SPOOFER = 3, // Proven spoofing with NO prior ban link -> disable spoofer + appeal receipt
    KRY_DECISION_BLOCK_REID_OR_BAN    = 4, // Confirmed ban evasion / crypto tamper / VM forgery / fraud cluster
    KRY_DECISION_ERROR                = 5,
    KRY_DECISION_GATE_EXIT_VM         = 6, // Guest VM detected -> ask user to exit VM (NO false ban)
    KRY_DECISION_GATE_EXIT_CLOUD_PC   = 7  // Cloud PC / RDP / headless streaming farm -> exit Cloud PC (NO false ban)
} KryAsDecision;

typedef enum KryAsModuleFlags {
    KRY_MOD_ALL               = 0x00000000u, // 0 = enable all modules (default)
    KRY_MOD_CORE_HW           = 0x00000001u,
    KRY_MOD_DEEP_EARTH        = 0x00000002u,
    KRY_MOD_GUEST_VM          = 0x00000004u,
    KRY_MOD_SCORCHED_OS       = 0x00000008u,
    KRY_MOD_ANTI_DMA          = 0x00000010u,
    KRY_MOD_ANTI_CLOUD_PC     = 0x00000020u,
    KRY_MOD_QUANTUM_BUS_NET   = 0x00000040u,
    KRY_MOD_HUMAN_PASSPORT    = 0x00000080u,
    KRY_MOD_RAW_KINEMATICS    = 0x00000100u,
    KRY_MOD_ENTANGLED_V10     = 0x00000200u,
    KRY_MOD_SILICON_ABYSS_V11 = 0x00000400u,
    KRY_MOD_HARDWARE_ATLAS_V12= 0x00000800u
} KryAsModuleFlags;

typedef struct KryAsConfig {
    KryAsPreset preset;
    int         requireUserConsent; // 1 = privacy consent confirmed
    const char* tracerSandboxDir;   // Optional custom sandbox dir (NULL = default)
    uint32_t    moduleMask;         // Bitmask of KryAsModuleFlags (0 = KRY_MOD_ALL)
    const char* tenantSalt;         // Optional per-game/tenant Cancelable BioHash Q_tenant secret
    int         shadowObserveOnly;  // 1 = Dry-run pilot mode (ALWAYS returns ALLOW to host app, logs telemetry only)
} KryAsConfig;

typedef struct KryAsAuditSummary {
    int  trustScore;                // 0..100 (asymmetric 5-axis)
    int  spooferDetected;           // 1 if cross-layer Ring-3 spoofer evidence found
    int  hypervisorOrVmRisk;        // 0..100 (Ring -1 / VM farm detector)
    int  tpmHardwarePresent;        // 1 if TPM 2.0 EK readable
    int  tpmEkCaPinned;             // 1 if manufacturer EKCert verified
    int  pcieSlotCount;
    int  acpiTableCount;
    int  hidFleetCount;
    int  audioEndpointCount;
    int  deviceLedgerTokenCount;
    int  moduleStompTampered;
    int  sleepObfSuspects;
    int  isGuestVm;                 // 1 ONLY for real Guest VMs (0 for Win11 VBS/WSL2 bare-metal host)
    int  osBirthAnchorsCollected;   // 0..5 immutable OS-install DNA anchors
    int  dmaRiskScore;              // 0..100 Ring-3 FPGA / FT601 / cloned PCIe DMA risk
    int  isCloudOrRemotePc;         // 1 if active RDP / Cloud vGPU / Shadow / Headless stream farm
    int  loaderPaleoScore;          // 0..100 deleted spoofer/mapper execution ghost score
    int  memTripwireTripped;        // >0 if untouched private MEM_COMMIT decoy pages were scraped externally
    int  vpnSplitRouteDetected;     // 1 if split-route or low-MTU VPN tunnel clamping active
    int  hidDualInjectionSuspected; // 1 if >=2 simultaneous mouse hDevices injected HID packets (KMBox/DMA)
    double dramRowMissNs;
    double nvme4kP50Us;
    double bioMotorStability;
    double dmaBusJitterRatio;       // CLFLUSH+RDTSCP coherent p95/p50 bus-contention ratio
    double humanMotorMaturity;      // 0..1 behavioral maturity (low for new PC learners -> Zero-FP)
    double tremor8To12HzRatio;      // Physiological 8-12Hz wrist micro-tremor DFT band energy
    char compositeHardwareId[65];   // Privacy-safe SHA-256 hardware graph digest
    char dramSiliconHash[32];
    char nvmeCurveHash[32];
    char siliconPuf4Hash[32];
    char guestVmType[32];           // BARE_METAL | HOST_VBS_ROOT | VMWARE | VIRTUALBOX | QEMU_KVM | HYPERV_GUEST | STEALTH_KVM_PASSTHROUGH
    char humanBehavDigest[32];      // Zero-PII 64-d Behavioral DNA digest (KRYH seed)
    char hidCrystalSyncHash[32];    // Joint HID-to-Silicon sync digest (bridges KRYM <-> KRYH)
    char lowestCategory[48];
    char primaryReason[160];
    int  apiHooksDetected;          // Number of hooked Win32/NT HWID APIs detected vs clean System32 PE on disk
    int  atlasContradictions;       // Hardware Atlas cross-subsystem contradiction count
    char boardOem[32];              // Detected motherboard OEM family (e.g. Gigabyte, ASUS, MSI, Dell, Lenovo)
} KryAsAuditSummary;

typedef struct KryAsServerVerdict {
    KryAsDecision decision;
    int           exitCode;
    int           trustScore;
    char          summary[256];
} KryAsServerVerdict;

// Return SDK semantic version string ("1.0.0") and packed integer (0x00010000).
KRY_AS_API const char* KryAsGetVersionString(void);
KRY_AS_API int         KryAsGetVersionPacked(void);

// Populate a KryAsConfig struct with production defaults (Competitive, Consent=1, All Modules, Enforcement=ON).
KRY_AS_API void        KryAsDefaultConfig(KryAsConfig* outCfg);

// Convert a KryAsDecision enum to a stable ASCII identifier string.
KRY_AS_API const char* KryAsDecisionName(KryAsDecision decision);

// Initialize KRY Identity Shield runtime with policy preset. Returns 1 on success.
KRY_AS_API int KryAsInit(const KryAsConfig* cfg);

// Collect pure Ring-3 hardware identity, 4-Crystal Silicon PUF, GPU Compute PUF,
// DRAM/NVMe physics, Hardware Atlas OEM/API-Hook audit, and OS Archaeology.
KRY_AS_API int KryAsCollectAudit(KryAsAuditSummary* outSummary);

// Run full Zero-Trust attested session against KRY_IdentityServer
// (ECDH-P256 + HW TPM2_Quote + 5-Layer Dynamic VM + Active Silicon & Reflex Challenges
//  + 8-Model 101.73M CUDA Neural Ensemble + Bayesian SPRT).
KRY_AS_API int KryAsVerifyWithServer(const char* host,
                                     int port,
                                     const char* accountId,
                                     int userConsent,
                                     int heartbeatSeconds,
                                     KryAsServerVerdict* outVerdict);

// Scan / purge 14-channel self-healing post-ban tracers (for compliance/testing).
KRY_AS_API int KryAsScanPostBanTracers(int* outFoundCount, int* outTotalChannels);
KRY_AS_API int KryAsPurgePostBanTracers(void);

// Serialize KryAsAuditSummary into a clean JSON string for telemetry/backend logging.
KRY_AS_API int KryAsFormatAuditJson(const KryAsAuditSummary* sum, char* outBuf, int bufCap);

#ifdef __cplusplus
}
#endif
