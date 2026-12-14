#include "kernel_bridge.hpp"
#include <algorithm>
#include <cstring>
#include <sstream>

namespace kry {

namespace {

uint64_t Fnv1a64Local(const uint8_t* data, size_t len, uint64_t seed = 14695981039346656037ULL) {
    uint64_t h = seed;
    for (size_t i = 0; i < len; ++i) {
        h ^= static_cast<uint64_t>(data[i]);
        h *= 1099511628211ULL;
    }
    return h;
}

uint64_t QueryRing3FwTableFnv64(DWORD sig, DWORD tableId, bool& outFound) {
    outFound = false;
    UINT sz = GetSystemFirmwareTable(sig, tableId, nullptr, 0);
    if (sz == 0 || sz > 524288) return 0ULL;
    std::vector<uint8_t> buf(sz);
    if (GetSystemFirmwareTable(sig, tableId, buf.data(), sz) != sz) return 0ULL;
    outFound = true;
    return Fnv1a64Local(buf.data(), buf.size());
}

} // namespace

void ComputeRing3FirmwareHashes(uint64_t& outSmbiosFnv64, uint64_t& outAcpiFnv64) {
    bool okR = false, okF = false, okM = false;
    outSmbiosFnv64 = QueryRing3FwTableFnv64('RSMB', 0, okR);
    uint64_t facp = QueryRing3FwTableFnv64('ACPI', 'PCAF', okF);
    uint64_t mcfg = QueryRing3FwTableFnv64('ACPI', 'GFCM', okM);
    outAcpiFnv64 = facp ^ (mcfg * 0x9E3779B97F4A7C15ULL);
}

std::string FormatIrpHookMask(uint32_t mask) {
    if (mask == 0) return "NONE";
    struct BitName { uint32_t bit; const char* name; };
    static const BitName kBits[] = {
        { KRY_IRP_HOOK_DISK,     "disk.sys"     },
        { KRY_IRP_HOOK_STORPORT, "storport.sys" },
        { KRY_IRP_HOOK_STORNVME, "stornvme.sys" },
        { KRY_IRP_HOOK_NDIS,     "ndis.sys"     },
        { KRY_IRP_HOOK_NSIPROXY, "nsiproxy.sys" },
        { KRY_IRP_HOOK_TPM,      "tpm.sys"      },
        { KRY_IRP_HOOK_MOUCLASS, "mouclass.sys" },
        { KRY_IRP_HOOK_KBDCLASS, "kbdclass.sys" },
        { KRY_IRP_HOOK_PCI,      "pci.sys"      }
    };
    std::string out;
    for (const auto& b : kBits) {
        if (mask & b.bit) {
            if (!out.empty()) out += "+";
            out += b.name;
        }
    }
    return out.empty() ? "UNKNOWN" : out;
}

void EvaluateKernelXRayFindings(KernelXRayStatus& st) {
    st.kernelRiskScore = 0;
    st.deterministicKernelProof = false;
    st.deterministicProofTag.clear();
    st.findings.clear();

    if (!st.driverConnected && !st.simulatedRing0) {
        return;
    }

    const auto& r = st.report;
    std::vector<std::string> proofs;

    if (r.nmiUnbackedRipCount > 0) {
        st.kernelRiskScore += 85;
        proofs.push_back("R0_NMI_UNBACKED_KERNEL_RIP");
        std::ostringstream oss;
        oss << "All-Core IPI/NMI caught kernel RIP outside signed modules (count="
            << r.nmiUnbackedRipCount << ", RIP=0x" << std::hex << r.lastNmiUnbackedRip << std::dec << ")";
        st.findings.push_back(oss.str());
    }

    if (r.unbackedSysThreadCount > 0) {
        st.kernelRiskScore += 75;
        proofs.push_back("R0_UNBACKED_BIGPOOL_SYS_THREAD");
        std::ostringstream oss;
        oss << "Unbacked System(PID 4) Thread executing outside signed kernel modules (count="
            << r.unbackedSysThreadCount << ", RIP=0x" << std::hex << r.lastUnbackedRip << std::dec << ")";
        st.findings.push_back(oss.str());
    }

    if (r.irpHookedDriverCount > 0 || r.irpHookMask != 0) {
        st.kernelRiskScore += 72;
        std::string hooked = FormatIrpHookMask(r.irpHookMask);
        proofs.push_back("R0_IRP_DISPATCH_HOOK(" + hooked + ")");
        st.findings.push_back("Driver MajorFunction IRP dispatch table hooked outside module bounds: " + hooked);
    }

    if (r.irpInlineHookedCount > 0 || r.irpInlineHookMask != 0) {
        st.kernelRiskScore += 76;
        std::string inlined = FormatIrpHookMask(r.irpInlineHookMask);
        proofs.push_back("R0_INLINE_DETOUR_HOOK(" + inlined + ")");
        st.findings.push_back("12-byte inline kernel detour detected inside driver dispatch prologue: " + inlined);
    }

    if (r.remoteThreadInjectCount > 0) {
        st.kernelRiskScore += 68;
        proofs.push_back("R0_REMOTE_THREAD_INJECTION");
        st.findings.push_back("Cross-process remote thread injected into protected game (injectorPid=" +
                              std::to_string(r.lastInjectorPid) + ", tid=" + std::to_string(r.lastInjectedTid) + ")");
    }

    if (r.obThreadStrippedCount > 0) {
        st.kernelRiskScore += (std::min)(60, static_cast<int>(r.obThreadStrippedCount) * 20);
        st.findings.push_back("ObRegisterCallbacks(Thread) stripped " + std::to_string(r.obThreadStrippedCount) +
                              " SUSPEND/SET_CONTEXT hijack attempt(s) (lastPid=" + std::to_string(r.obLastAttackerPid) + ")");
        if (r.obThreadStrippedCount >= 3) {
            proofs.push_back("R0_THREAD_HIJACK_OB_ASSAULT");
        }
    }

    if (r.obStrippedHandleCount > 0) {
        int add = (std::min)(55, static_cast<int>(r.obStrippedHandleCount) * 14);
        st.kernelRiskScore += add;
        st.findings.push_back("ObRegisterCallbacks(Process) stripped " + std::to_string(r.obStrippedHandleCount) +
                              " unauthorized VM_READ/WRITE handle attempt(s) (lastPid=" +
                              std::to_string(r.obLastAttackerPid) + ")");
        if (r.obStrippedHandleCount >= 5) {
            proofs.push_back("R0_PERSISTENT_OB_VM_HANDLE_ASSAULT");
        }
    }

    if (r.gameRwxRegions > 0) {
        st.kernelRiskScore += (std::min)(55, static_cast<int>(r.gameRwxRegions) * 20);
        st.findings.push_back("Ring-0 VAD X-Ray found " + std::to_string(r.gameRwxRegions) +
                              " private RWX executable region(s) inside protected game");
        if (r.gameRwxRegions >= 3 || (r.obStrippedHandleCount > 0 || r.obThreadStrippedCount > 0 || r.remoteThreadInjectCount > 0)) {
            proofs.push_back("R0_GAME_VAD_MANUAL_MAP_SHELLCODE");
        }
    }

    // Minifilter File System Shield checks
    if (r.fltBlockedTamperWrites > 0) {
        st.kernelRiskScore += 65;
        std::string target = r.fltLastBlockedFile[0] ? std::string(r.fltLastBlockedFile) : "protected_asset";
        proofs.push_back("R0_MINIFILTER_FILE_TAMPER(" + target + ")");
        st.findings.push_back("FS Minifilter blocked unauthorized write/delete/rename on '" + target +
                              "' (blocks=" + std::to_string(r.fltBlockedTamperWrites) + ")");
    }
    if (r.fltSuspiciousSysOrDllDrops > 0) {
        st.kernelRiskScore += 22;
        st.findings.push_back("FS Minifilter observed " + std::to_string(r.fltSuspiciousSysOrDllDrops) +
                              " .sys/kdmapper file drop(s) in Temp/Desktop/Downloads (Watch/Remediate only)");
    }

    // Ring-0 vs Ring-3 Firmware Hardware Truth Cross-Check
    if (r.kernelFwAudited != 0 && st.r3SmbiosFnv64 != 0 && r.kernelSmbiosFnv64 != 0) {
        st.hwTruthCrossChecked = true;
        bool smbiosDiff = (r.kernelSmbiosFnv64 != st.r3SmbiosFnv64);
        bool acpiDiff   = (r.kernelAcpiFnv64 != 0 && st.r3AcpiFnv64 != 0 && r.kernelAcpiFnv64 != st.r3AcpiFnv64);
        if (smbiosDiff || acpiDiff) {
            st.hwTruthMismatch = true;
            st.kernelRiskScore += 80;
            proofs.push_back("R0_VS_R3_FIRMWARE_HOOK_MISMATCH");
            st.findings.push_back("Ring-0 Kernel SMBIOS/ACPI FNV-1a diverges from Ring-3 GetSystemFirmwareTable (API Hook Spoofer!)");
        }
    }

    if (r.selfIntegrityIntact == 0 && r.selfCodeHash32 != 0) {
        st.kernelRiskScore += 90;
        proofs.push_back("R0_KERNEL_SELF_TAMPER");
        st.findings.push_back("KRY_Kernel.sys own dispatch/callback .text FNV-1a hash mutated (inline patch)");
    }

    if (r.kernelDr7Active != 0) {
        st.kernelRiskScore += 70;
        proofs.push_back("R0_KERNEL_DR7_HWBP");
        st.findings.push_back("Kernel-mode hardware debug register DR7 active on CPU core");
    }

    if (r.byovdImageLoadCount > 0 || r.byovdServiceResidualCount > 0) {
        st.kernelRiskScore += 32;
        st.findings.push_back("BYOVD/vulnerable kernel driver observed (live=" +
                              std::to_string(r.byovdImageLoadCount) + ", svcResidual=" +
                              std::to_string(r.byovdServiceResidualCount) + ") -> Remediation Gate (No False Ban)");
    }

    if (r.kdDebuggerAttached != 0) {
        st.kernelRiskScore += 35;
        st.findings.push_back("Windows Kernel Debugger attached (KdDebuggerNotPresent=FALSE) -> Pre-Launch Gate (No False Ban)");
    }

    if (r.dseTamperSuspected != 0 || (r.codeIntegrityFlags & KRY_CI_TESTSIGNING) != 0 ||
        ((r.codeIntegrityFlags & KRY_CI_ENABLED) == 0 && r.codeIntegrityFlags != 0)) {
        st.kernelRiskScore += 40;
        st.findings.push_back("Kernel Code Integrity / DSE weakened or TestSigning active -> Remediation Gate");
    }

    if (r.cr0WpEnabled == 0 && (st.driverConnected || st.simulatedRing0)) {
        st.kernelRiskScore += 60;
        proofs.push_back("R0_CR0_WRITE_PROTECT_CLEARED");
        st.findings.push_back("CPU CR0.WP (Write Protect) cleared — active Ring-0 kernel code patching");
    }

    if (r.hvPresentBit != 0 && r.kernelRdtscCpuidCycles >= 1800) {
        st.kernelRiskScore += 72;
        proofs.push_back("R0_HV_VMEXIT_LATENCY_SPIKE");
        st.findings.push_back("Ring-0 bare-metal RDTSC-CPUID VM-Exit spike (" +
                              std::to_string(r.kernelRdtscCpuidCycles) + " cyc, HV=" + std::string(r.hvVendor) + ")");
    }

    if (r.pcieFpgaSuspectCount > 0 || (r.pcieDmaRiskFlags & (KRY_DMA_FPGA_VENDOR_FOUND | KRY_DMA_UNVERIFIED_BUSMSTR)) != 0) {
        st.kernelRiskScore += 38;
        st.findings.push_back("PCIe FPGA/DMA Bus-Master exposure (fpga=" + std::to_string(r.pcieFpgaSuspectCount) +
                              ", flags=0x" + std::to_string(r.pcieDmaRiskFlags) + ") -> Device Remediation + ML Watch");
    }

    st.kernelRiskScore = (std::min)(100, st.kernelRiskScore);
    if (!proofs.empty()) {
        st.deterministicKernelProof = true;
        for (size_t i = 0; i < proofs.size(); ++i) {
            if (i) st.deterministicProofTag += "+";
            st.deterministicProofTag += proofs[i];
        }
    }
}

KernelXRayStatus ProbeKernelXRay(uint32_t protectedGamePid, bool triggerFreshSweep) {
    KernelXRayStatus st;
    std::memset(&st.report, 0, sizeof(st.report));
    ComputeRing3FirmwareHashes(st.r3SmbiosFnv64, st.r3AcpiFnv64);

    HANDLE hDev = CreateFileW(
        KRY_DEVICE_USER_PATH,
        GENERIC_READ | GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr
    );

    if (hDev == INVALID_HANDLE_VALUE) {
        st.driverConnected = false;
        st.modeNote = "RING3_FALLBACK(KRY_Kernel.sys_not_loaded)";
        return st;
    }

    st.driverConnected = true;
    st.modeNote = "RING0_LIVE(\\\\.\\KRY_Kernel_V1)";

    KRY_KERNEL_HANDSHAKE_REQ hReq{};
    hReq.abiVersion       = KRY_KERNEL_ABI_VERSION;
    hReq.protectedGamePid = protectedGamePid;
    hReq.agentPid         = GetCurrentProcessId();
    hReq.clientNonce      = GetTickCount64() ^ 0x517CC1B727220A95ULL;

    KRY_KERNEL_HANDSHAKE_RESP hResp{};
    DWORD bytesRet = 0;
    if (DeviceIoControl(hDev, IOCTL_KRY_HANDSHAKE, &hReq, sizeof(hReq), &hResp, sizeof(hResp), &bytesRet, nullptr) &&
        bytesRet >= sizeof(hResp)) {
        uint64_t expectedEcho = hReq.clientNonce ^ hResp.kernelBootNonce ^ 0x4B52595230585259ULL;
        st.handshakeVerified = (hResp.abiVersion == KRY_KERNEL_ABI_VERSION && hResp.sessionEchoXor == expectedEcho);
    }

    DWORD ioctl = triggerFreshSweep ? IOCTL_KRY_FIRE_NMI_SWEEP : IOCTL_KRY_GET_XRAY_SNAPSHOT;
    bytesRet = 0;
    if (DeviceIoControl(hDev, ioctl, nullptr, 0, &st.report, sizeof(st.report), &bytesRet, nullptr) &&
        bytesRet >= sizeof(st.report)) {
        EvaluateKernelXRayFindings(st);
    }

    CloseHandle(hDev);
    return st;
}

} // namespace kry
