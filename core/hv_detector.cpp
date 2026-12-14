#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "hv_detector.hpp"
#include <Windows.h>
#include <intrin.h>

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstring>
#include <sstream>
#include <thread>
#include <vector>

namespace kry {

namespace {

using NTSTATUS_KRY = LONG;
using PFN_NtQuerySystemInformation = NTSTATUS_KRY(NTAPI*)(ULONG, PVOID, ULONG, PULONG);

struct SYSTEM_CODEINTEGRITY_INFORMATION_KRY {
    ULONG Length;
    ULONG CodeIntegrityOptions;
};

constexpr ULONG KRY_SYSTEM_CODEINTEGRITY_INFO = 0x67;
constexpr ULONG KRY_CI_ENABLED       = 0x00000001u;
constexpr ULONG KRY_CI_TESTSIGN      = 0x00000002u;
constexpr ULONG KRY_CI_DEBUG_MODE    = 0x00000080u;
constexpr ULONG KRY_CI_HVCI_KMCI     = 0x00000400u;

struct KSYSTEM_TIME_KRY {
    ULONG LowPart;
    LONG  High1Time;
    LONG  High2Time;
};

uint64_t ReadKUserInterruptTime100ns() {
    // Architectural KUSER_SHARED_DATA::InterruptTime at fixed address 0x7FFE0008
    const volatile auto* kt = reinterpret_cast<const volatile KSYSTEM_TIME_KRY*>(0x7FFE0008ULL);
    for (int i = 0; i < 64; ++i) {
        LONG hi1 = kt->High1Time;
        _ReadWriteBarrier();
        ULONG lo = kt->LowPart;
        _ReadWriteBarrier();
        LONG hi2 = kt->High2Time;
        if (hi1 == hi2) {
            return (static_cast<uint64_t>(static_cast<uint32_t>(hi1)) << 32) | lo;
        }
    }
    return 0;
}

double MedianOf(std::vector<double>& v) {
    if (v.empty()) return 0.0;
    size_t mid = v.size() / 2;
    std::nth_element(v.begin(), v.begin() + mid, v.end());
    return v[mid];
}

void ProbeCpuidAndCodeIntegrity(HypervisorAuditInfo& out) {
    int regs[4]{};
    __cpuid(regs, 1);
    out.cpuidHvBitSet = ((static_cast<uint32_t>(regs[2]) >> 31) & 1u) != 0;

    if (out.cpuidHvBitSet) {
        int hvRegs[4]{};
        __cpuid(hvRegs, 0x40000000);
        char vendor[13]{};
        std::memcpy(vendor + 0, &hvRegs[1], 4);
        std::memcpy(vendor + 4, &hvRegs[2], 4);
        std::memcpy(vendor + 8, &hvRegs[3], 4);
        out.hvVendor = vendor;

        int ifRegs[4]{};
        __cpuid(ifRegs, 0x40000001);
        char iface[5]{};
        std::memcpy(iface, &ifRegs[0], 4);
        out.hvInterface = iface;

        out.isMicrosoftHv = (out.hvVendor == "Microsoft Hv");
        if (!out.isMicrosoftHv) {
            out.rogueHvVendorDetected = true;
            std::string desc = out.hvVendor.empty() ? "<hidden-empty-vendor>" : out.hvVendor;
            out.findings.push_back("Non-Microsoft hypervisor vendor advertised: " + desc);
        }
    } else {
        out.hvVendor = "BareMetal";
        out.hvInterface = "none";
    }

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll) {
        auto pNtQsi = reinterpret_cast<PFN_NtQuerySystemInformation>(
            GetProcAddress(ntdll, "NtQuerySystemInformation"));
        if (pNtQsi) {
            SYSTEM_CODEINTEGRITY_INFORMATION_KRY ci{};
            ci.Length = sizeof(ci);
            ULONG retLen = 0;
            if (pNtQsi(KRY_SYSTEM_CODEINTEGRITY_INFO, &ci, sizeof(ci), &retLen) == 0) {
                out.codeIntegrityFlags = ci.CodeIntegrityOptions;
                if ((ci.CodeIntegrityOptions & KRY_CI_ENABLED) == 0) {
                    out.codeIntegrityHealthy = false;
                    out.findings.push_back("Kernel Code Integrity (DSE) is DISABLED");
                }
                if ((ci.CodeIntegrityOptions & KRY_CI_TESTSIGN) != 0) {
                    out.codeIntegrityHealthy = false;
                    out.findings.push_back("Windows TESTSIGNING mode is ENABLED");
                }
                if ((ci.CodeIntegrityOptions & KRY_CI_DEBUG_MODE) != 0) {
                    out.codeIntegrityHealthy = false;
                    out.findings.push_back("Kernel DEBUG mode is ENABLED");
                }
            }
        }
    }
}

void ProbeCpuidLatency(HypervisorAuditInfo& out) {
    DWORD_PTR prevAff = SetThreadAffinityMask(GetCurrentThread(), 1ULL);
    int prevPrio = GetThreadPriority(GetCurrentThread());
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);

    unsigned int aux = 0;
    std::vector<double> baseSamples;
    std::vector<double> cpuidSamples;
    baseSamples.reserve(96);
    cpuidSamples.reserve(96);

    // Warm up caches & branch predictor
    for (int w = 0; w < 16; ++w) {
        int tmp[4]{};
        __cpuid(tmp, 0);
    }

    for (int i = 0; i < 96; ++i) {
        _mm_lfence();
        uint64_t b0 = __rdtscp(&aux);
        _mm_lfence();
        uint64_t b1 = __rdtscp(&aux);
        if (b1 > b0) baseSamples.push_back(static_cast<double>(b1 - b0));

        int info[4]{};
        _mm_lfence();
        uint64_t c0 = __rdtscp(&aux);
        __cpuid(info, 0);
        uint64_t c1 = __rdtscp(&aux);
        if (c1 > c0) cpuidSamples.push_back(static_cast<double>(c1 - c0));
    }

    SetThreadPriority(GetCurrentThread(), prevPrio);
    if (prevAff) SetThreadAffinityMask(GetCurrentThread(), prevAff);

    out.baselineRdtscCycles = MedianOf(baseSamples);
    double rawMedian = MedianOf(cpuidSamples);
    out.cpuidVmExitCycles = (rawMedian > out.baselineRdtscCycles)
                                ? (rawMedian - out.baselineRdtscCycles)
                                : rawMedian;

    // Hidden stealth HV (HV bit=0) with CPUID exit > 1100 cyc, 3rd-party non-MS HV > 1500 cyc,
    // or nested hypervisor under Microsoft Hv root partition (> 4500 cyc).
    if (!out.cpuidHvBitSet && out.cpuidVmExitCycles > 1100.0) {
        out.cpuidTimingAnomalous = true;
        std::ostringstream oss;
        oss << "Hidden Ring -1 VM-Exit timing with CPUID.HV=0 (" << static_cast<int>(out.cpuidVmExitCycles) << " cyc)";
        out.findings.push_back(oss.str());
    } else if (!out.isMicrosoftHv && out.cpuidHvBitSet && out.cpuidVmExitCycles > 1500.0) {
        out.cpuidTimingAnomalous = true;
        std::ostringstream oss;
        oss << "Rogue HV CPUID VM-Exit latency (" << static_cast<int>(out.cpuidVmExitCycles) << " cyc)";
        out.findings.push_back(oss.str());
    } else if (out.isMicrosoftHv && out.cpuidVmExitCycles > 4500.0) {
        out.cpuidTimingAnomalous = true;
        std::ostringstream oss;
        oss << "Nested Hypervisor CPUID spike under Microsoft Hv (" << static_cast<int>(out.cpuidVmExitCycles) << " cyc)";
        out.findings.push_back(oss.str());
    }
}

void ProbeCrossCoreTscRace(HypervisorAuditInfo& out) {
    if (std::thread::hardware_concurrency() < 2) {
        out.crossCoreTscSpoofRatio = 1.0;
        return;
    }

    struct alignas(64) SharedCounterPad {
        std::atomic<uint64_t> ticks{0};
    };
    struct alignas(64) ControlPad {
        std::atomic<bool> ready{false};
        std::atomic<bool> stop{false};
    };

    SharedCounterPad counter;
    ControlPad ctrl;

    std::thread sibling([&]() {
        // Pin sibling counter to logical CPU 1 (or 2) while main thread stays on CPU 0
        DWORD_PTR mask = (std::thread::hardware_concurrency() >= 4) ? 4ULL : 2ULL;
        SetThreadAffinityMask(GetCurrentThread(), mask);
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
        ctrl.ready.store(true, std::memory_order_release);
        while (!ctrl.stop.load(std::memory_order_acquire)) {
            counter.ticks.fetch_add(1, std::memory_order_relaxed);
        }
    });

    while (!ctrl.ready.load(std::memory_order_acquire)) {
        SwitchToThread();
    }

    DWORD_PTR prevAff = SetThreadAffinityMask(GetCurrentThread(), 1ULL);
    int prevPrio = GetThreadPriority(GetCurrentThread());
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);

    std::vector<double> trialRatios;
    trialRatios.reserve(5);
    unsigned int aux = 0;

    for (int t = 0; t < 5; ++t) {
        // Phase A: non-VM-exit arithmetic loop (~40-80us)
        uint64_t sink = 0x123456789ABCDEF0ULL;
        uint64_t c0 = counter.ticks.load(std::memory_order_relaxed);
        uint64_t t0 = __rdtscp(&aux);
        for (int k = 0; k < 25000; ++k) {
            sink = (sink ^ static_cast<uint64_t>(k)) * 6364136223846793005ULL + 1ULL;
            _mm_pause();
        }
        uint64_t t1 = __rdtscp(&aux);
        uint64_t c1 = counter.ticks.load(std::memory_order_relaxed);
        volatile uint64_t keep = sink;
        (void)keep;

        // Phase B: CPUID burst (forces VM-Exit on Core 0 if hypervisor hooks CPUID)
        uint64_t c2 = counter.ticks.load(std::memory_order_relaxed);
        uint64_t t2 = __rdtscp(&aux);
        for (int k = 0; k < 600; ++k) {
            int regs[4]{};
            __cpuid(regs, 0);
        }
        uint64_t t3 = __rdtscp(&aux);
        uint64_t c3 = counter.ticks.load(std::memory_order_relaxed);

        uint64_t dTscA = (t1 > t0) ? (t1 - t0) : 1ULL;
        uint64_t dCntA = (c1 > c0) ? (c1 - c0) : 1ULL;
        uint64_t dTscB = (t3 > t2) ? (t3 - t2) : 1ULL;
        uint64_t dCntB = (c3 > c2) ? (c3 - c2) : 1ULL;

        double rateA = static_cast<double>(dCntA) / static_cast<double>(dTscA);
        double rateB = static_cast<double>(dCntB) / static_cast<double>(dTscB);
        if (rateA > 1e-9) {
            trialRatios.push_back(rateB / rateA);
        }
    }

    ctrl.stop.store(true, std::memory_order_release);
    SetThreadPriority(GetCurrentThread(), prevPrio);
    if (prevAff) SetThreadAffinityMask(GetCurrentThread(), prevAff);
    if (sibling.joinable()) sibling.join();

    double medRatio = MedianOf(trialRatios);
    out.crossCoreTscSpoofRatio = (medRatio > 0.0) ? medRatio : 1.0;

    // If hypervisor rewinds RDTSC on Core 0 during CPUID, rateB/rateA jumps well above 3.0x
    if (out.crossCoreTscSpoofRatio > 3.2) {
        out.tscSpoofDesyncDetected = true;
        std::ostringstream oss;
        oss << "Cross-core RDTSC spoof desync detected (ratio=" << out.crossCoreTscSpoofRatio << "x)";
        out.findings.push_back(oss.str());
    }
}

void ProbeThreeClockCoherence(HypervisorAuditInfo& out) {
    LARGE_INTEGER freq{}, q0{}, q1{};
    QueryPerformanceFrequency(&freq);
    if (freq.QuadPart <= 0) return;

    unsigned int aux = 0;
    uint64_t k0 = ReadKUserInterruptTime100ns();
    QueryPerformanceCounter(&q0);
    uint64_t t0 = __rdtscp(&aux);

    Sleep(30);

    uint64_t k1 = ReadKUserInterruptTime100ns();
    QueryPerformanceCounter(&q1);
    uint64_t t1 = __rdtscp(&aux);

    double dtQpcMs = static_cast<double>(q1.QuadPart - q0.QuadPart) * 1000.0 / static_cast<double>(freq.QuadPart);
    double dtKuserMs = (k1 > k0) ? (static_cast<double>(k1 - k0) / 10000.0) : dtQpcMs;
    (void)t0;
    (void)t1;

    if (dtQpcMs > 5.0 && dtKuserMs > 5.0) {
        double pct = std::abs(dtQpcMs - dtKuserMs) / (std::max)(dtQpcMs, dtKuserMs) * 100.0;
        out.threeClockDriftPct = pct;
        if (pct > 15.0) {
            out.threeClockCoherent = false;
            std::ostringstream oss;
            oss << "3-Clock divergence QPC vs KUSER_SHARED_DATA InterruptTime (" << pct << "%)";
            out.findings.push_back(oss.str());
        }
    }
}

void ProbeEptPageBoundary(HypervisorAuditInfo& out) {
    // Two contiguous 4KB pages; test Execute+Read transition across page boundary (4094..4097)
    auto* mem = static_cast<uint8_t*>(VirtualAlloc(nullptr, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    if (!mem) return;

    // Page 0 tail & Page 1 head: tiny RET stubs (0xC3) + sentinel bytes
    mem[4090] = 0xC3;
    mem[4096] = 0xC3;
    volatile uint8_t* watchByte = mem + 4097;
    *watchByte = 0x5A;

    using FnStub = void(*)();
    auto fn0 = reinterpret_cast<FnStub>(mem + 4090);
    auto fn1 = reinterpret_cast<FnStub>(mem + 4096);

    DWORD_PTR prevAff = SetThreadAffinityMask(GetCurrentThread(), 1ULL);
    unsigned int aux = 0;

    for (int w = 0; w < 16; ++w) { fn0(); fn1(); (void)*watchByte; }

    std::vector<double> samples;
    samples.reserve(64);
    for (int i = 0; i < 64; ++i) {
        _mm_lfence();
        uint64_t s0 = __rdtscp(&aux);
        fn0();
        uint8_t x = *watchByte;
        fn1();
        uint64_t s1 = __rdtscp(&aux);
        (void)x;
        if (s1 > s0) samples.push_back(static_cast<double>(s1 - s0));
    }
    if (prevAff) SetThreadAffinityMask(GetCurrentThread(), prevAff);
    VirtualFree(mem, 0, MEM_RELEASE);

    double med = MedianOf(samples);
    out.eptPageBoundaryCycles = med;
    if (med > 4500.0) {
        out.eptSplitSuspected = true;
        std::ostringstream oss;
        oss << "Abnormal page-boundary Exec/Read latency (possible EPT split hook: " << static_cast<int>(med) << " cyc)";
        out.findings.push_back(oss.str());
    }
}

} // namespace

HypervisorAuditInfo RunHypervisorAudit(bool vbsOrHvciExpected) {
    HypervisorAuditInfo out{};
    ProbeCpuidAndCodeIntegrity(out);
    ProbeCpuidLatency(out);
    ProbeCrossCoreTscRace(out);
    ProbeThreeClockCoherence(out);
    ProbeEptPageBoundary(out);

    int risk = 0;
    if (out.rogueHvVendorDetected)  risk += 45;
    if (!out.codeIntegrityHealthy)  risk += 35;
    if (out.cpuidTimingAnomalous)   risk += 35;
    if (out.tscSpoofDesyncDetected) risk += 45;
    if (!out.threeClockCoherent)    risk += 25;
    if (out.eptSplitSuspected)      risk += 30;

    // Minor anomaly note if VBS claim doesn't match CPUID Microsoft Hv when HVCI claims running
    if (vbsOrHvciExpected && !out.cpuidHvBitSet) {
        risk += 20;
        out.findings.push_back("WMI reports VBS/HVCI active but CPUID HV bit is clear");
    }

    out.hvRiskScore = (std::min)(100, risk);
    out.rogueHypervisorSuspected = (out.hvRiskScore >= 35);
    return out;
}

} // namespace kry
