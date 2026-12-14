#pragma once

#ifdef _KERNEL_MODE
#include <fltKernel.h>
#else
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>
#include <winioctl.h>
#include <stdint.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define KRY_KERNEL_ABI_VERSION      0x00020300U
#define KRY_DEVICE_NT_NAME          L"\\Device\\KRY_Kernel_V1"
#define KRY_DEVICE_DOS_NAME         L"\\DosDevices\\KRY_Kernel_V1"
#define KRY_DEVICE_USER_PATH        L"\\\\.\\KRY_Kernel_V1"

#define FILE_DEVICE_KRY_AC          0x8000U

#define IOCTL_KRY_HANDSHAKE         CTL_CODE(FILE_DEVICE_KRY_AC, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_KRY_GET_XRAY_SNAPSHOT CTL_CODE(FILE_DEVICE_KRY_AC, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_KRY_TRIGGER_AUDIT     CTL_CODE(FILE_DEVICE_KRY_AC, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_KRY_UNPROTECT_PID     CTL_CODE(FILE_DEVICE_KRY_AC, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_KRY_FIRE_NMI_SWEEP    CTL_CODE(FILE_DEVICE_KRY_AC, 0x805, METHOD_BUFFERED, FILE_ANY_ACCESS)

// Active callback bitmask
#define KRY_CB_OB_PROCESS           (1U << 0)
#define KRY_CB_PS_PROCESS           (1U << 1)
#define KRY_CB_PS_THREAD            (1U << 2)
#define KRY_CB_PS_IMAGE             (1U << 3)
#define KRY_CB_OB_THREAD            (1U << 4)
#define KRY_CB_NMI_CALLBACK         (1U << 5)
#define KRY_CB_FLT_MINIFILTER       (1U << 6)

// IRP MajorFunction pointer-hook OR inline-detour bitmask across 9 critical drivers
#define KRY_IRP_HOOK_DISK           (1U << 0)
#define KRY_IRP_HOOK_STORPORT       (1U << 1)
#define KRY_IRP_HOOK_STORNVME       (1U << 2)
#define KRY_IRP_HOOK_NDIS           (1U << 3)
#define KRY_IRP_HOOK_NSIPROXY       (1U << 4)
#define KRY_IRP_HOOK_TPM            (1U << 5)
#define KRY_IRP_HOOK_MOUCLASS       (1U << 6)
#define KRY_IRP_HOOK_KBDCLASS       (1U << 7)
#define KRY_IRP_HOOK_PCI            (1U << 8)

// PCIe / DMA Risk Flags
#define KRY_DMA_FPGA_VENDOR_FOUND   (1U << 0)  // Xilinx/Altera/Lattice FPGA PCIe device detected
#define KRY_DMA_IOMMU_INACTIVE      (1U << 1)  // Kernel DMA Protection / IOMMU remapping inactive
#define KRY_DMA_UNVERIFIED_BUSMSTR  (1U << 2)  // Unverified PCIe bridge / card capable of DMA

// Code Integrity / DSE flags
#define KRY_CI_ENABLED              (1U << 0)
#define KRY_CI_TESTSIGNING          (1U << 1)
#define KRY_CI_DEBUGMODE            (1U << 2)
#define KRY_CI_HVCI_UMCI            (1U << 3)

// Kernel event types for spinlock-protected ring buffer
#define KRY_KEVT_NONE               0U
#define KRY_KEVT_OB_PROC_STRIPPED   1U
#define KRY_KEVT_OB_THR_STRIPPED    2U
#define KRY_KEVT_REMOTE_THREAD      3U
#define KRY_KEVT_BYOVD_IMAGE        4U
#define KRY_KEVT_UNBACKED_THREAD    5U
#define KRY_KEVT_IRP_DISPATCH_HOOK  6U
#define KRY_KEVT_INLINE_DETOUR_HOOK 7U
#define KRY_KEVT_NMI_UNBACKED_RIP   8U
#define KRY_KEVT_GAME_PRIV_EXEC     9U
#define KRY_KEVT_PCIE_DMA_FPGA      10U
#define KRY_KEVT_SELF_TAMPER        11U
#define KRY_KEVT_FLT_GAME_TAMPER    12U
#define KRY_KEVT_FLT_SYS_DLL_DROP   13U
#define KRY_KEVT_HW_TRUTH_MISMATCH  14U

#define KRY_MAX_KERNEL_EVENTS       24

typedef struct _KRY_KERNEL_HANDSHAKE_REQ {
    unsigned int       abiVersion;
    unsigned int       protectedGamePid;
    unsigned int       agentPid;
    unsigned int       reserved;
    unsigned long long clientNonce;
} KRY_KERNEL_HANDSHAKE_REQ, *PKRY_KERNEL_HANDSHAKE_REQ;

typedef struct _KRY_KERNEL_HANDSHAKE_RESP {
    unsigned int       abiVersion;
    unsigned int       activeCallbacksMask;
    unsigned int       protectedGamePid;
    unsigned int       reserved;
    unsigned long long kernelBootNonce;
    unsigned long long sessionEchoXor;
} KRY_KERNEL_HANDSHAKE_RESP, *PKRY_KERNEL_HANDSHAKE_RESP;

typedef struct _KRY_KERNEL_EVENT {
    unsigned int       eventType;
    unsigned int       sourcePid;
    unsigned int       targetPidOrTid;
    unsigned int       flags;
    unsigned long long detailAddrOrMask;
    char               label[32];
} KRY_KERNEL_EVENT, *PKRY_KERNEL_EVENT;

typedef struct _KRY_KERNEL_XRAY_REPORT {
    unsigned int       abiVersion;
    unsigned int       activeCallbacksMask;
    unsigned int       protectedGamePid;
    unsigned int       kernelMonotonicSeq;

    // 1. Dual ObRegisterCallbacks (Process + Thread) Lockdown Audit
    unsigned int       obStrippedHandleCount;
    unsigned int       obThreadStrippedCount;
    unsigned int       obAllowedSystemCount;
    unsigned int       obLastAttackerPid;
    unsigned int       obLastDeniedMask;

    // 2. Process / Thread / Image Notify Telemetry + BYOVD Service Trace
    unsigned int       remoteThreadInjectCount;
    unsigned int       lastInjectorPid;
    unsigned int       lastInjectedTid;
    unsigned int       byovdImageLoadCount;
    unsigned int       byovdServiceResidualCount;
    unsigned int       totalImagesAudited;

    // 3. System Thread & Hardware NMI/IPI All-Core Stack-Walk Trap
    unsigned int       totalSysThreadsAudited;
    unsigned int       unbackedSysThreadCount;
    unsigned int       nmiSweepsExecuted;
    unsigned int       nmiSamplesCaptured;
    unsigned int       nmiUnbackedRipCount;
    unsigned int       loadedKernelModuleCount;
    unsigned long long lastUnbackedRip;
    unsigned long long lastNmiUnbackedRip;

    // 4. Critical Driver IRP Pointer + 12-Byte Inline Detour Integrity (9 Drivers)
    unsigned int       irpAuditedDriverCount;
    unsigned int       irpHookedDriverCount;
    unsigned int       irpHookMask;
    unsigned int       irpInlineHookedCount;
    unsigned int       irpInlineHookMask;

    // 5. Ring-0 Protected Game VAD / Private Executable Memory X-Ray
    unsigned int       gameVadScanned;
    unsigned int       gamePrivateExecRegions;
    unsigned int       gameRwxRegions;
    unsigned long long lastGamePrivExecAddr;

    // 6. Kernel Self-Defense, Debug Registers, Code Integrity & Bare-Metal Hypervisor Probe
    unsigned int       codeIntegrityFlags;
    unsigned int       cr0WpEnabled;
    unsigned int       cr4SmepEnabled;
    unsigned int       cr4SmapEnabled;
    unsigned int       kdDebuggerAttached;
    unsigned int       kernelDr7Active;
    unsigned int       selfIntegrityIntact;
    unsigned int       selfCodeHash32;
    unsigned int       hvPresentBit;
    unsigned int       kernelRdtscCpuidCycles;
    char               hvVendor[16];

    // 7. PCIe Bus / FPGA DMA Exposure & Boot Integrity
    unsigned int       pcieDevicesEnumerated;
    unsigned int       pcieFpgaSuspectCount;
    unsigned int       pcieDmaRiskFlags;
    unsigned int       dseTamperSuspected;
    unsigned long long kernelUptimeMs;

    // 8. Filesystem Minifilter Shield (FltRegisterFilter)
    unsigned int       fltRegistered;
    unsigned int       fltAuditedCreateOps;
    unsigned int       fltBlockedTamperWrites;
    unsigned int       fltSuspiciousSysOrDllDrops;
    char               fltLastBlockedFile[48];

    // 9. Direct Ring-0 Firmware / SMBIOS / ACPI Hardware Truth (unhookable from Ring-3)
    unsigned int       kernelFwAudited;
    unsigned int       kernelSmbiosSize;
    unsigned int       kernelAcpiFacpFound;
    unsigned int       kernelAcpiMcfgFound;
    unsigned long long kernelSmbiosFnv64;
    unsigned long long kernelAcpiFnv64;
    char               kernelSmbiosVendor[24];
    char               kernelSmbiosProduct[24];

    // 10. Recent Kernel Events Ring Buffer
    unsigned int       eventCount;
    KRY_KERNEL_EVENT   events[KRY_MAX_KERNEL_EVENTS];
} KRY_KERNEL_XRAY_REPORT, *PKRY_KERNEL_XRAY_REPORT;

#ifdef __cplusplus
}
#endif
