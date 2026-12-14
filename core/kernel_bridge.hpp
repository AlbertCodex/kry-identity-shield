#pragma once
#include "../include/kry_kernel_ioctl.h"
#include <string>
#include <vector>
#include <cstdint>

namespace kry {

struct KernelXRayStatus {
    bool                   driverConnected = false;
    bool                   simulatedRing0 = false;
    bool                   handshakeVerified = false;
    std::string            modeNote = "RING3_FALLBACK(KRY_Kernel.sys_not_loaded)";
    KRY_KERNEL_XRAY_REPORT report{};

    // Ring-3 vs Ring-0 Firmware Truth Cross-Check
    uint64_t               r3SmbiosFnv64 = 0;
    uint64_t               r3AcpiFnv64 = 0;
    bool                   hwTruthCrossChecked = false;
    bool                   hwTruthMismatch = false;

    int                    kernelRiskScore = 0; // 0..100
    bool                   deterministicKernelProof = false;
    std::string            deterministicProofTag;
    std::vector<std::string> findings;
};

// Connects to \\.\KRY_Kernel_V1 if loaded. Safely falls back to Ring-3 mode if driver is not running.
KernelXRayStatus ProbeKernelXRay(uint32_t protectedGamePid, bool triggerFreshSweep = true);

// Evaluates raw KRY_KERNEL_XRAY_REPORT into risk score, deterministic proof tags, and findings.
void EvaluateKernelXRayFindings(KernelXRayStatus& st);

// Formats IRP hook bitmask into human-readable driver names (e.g. "disk.sys+ndis.sys").
std::string FormatIrpHookMask(uint32_t mask);

// Computes FNV-1a 64-bit hashes of Ring-3 GetSystemFirmwareTable('RSMB'/'ACPI') for Ring-0 comparison.
void ComputeRing3FirmwareHashes(uint64_t& outSmbiosFnv64, uint64_t& outAcpiFnv64);

} // namespace kry
