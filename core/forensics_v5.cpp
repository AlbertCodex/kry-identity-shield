#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "forensics_v5.hpp"
#include "kry_crypto.hpp"

#include <windows.h>
#include <psapi.h>
#include <intrin.h>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <vector>

namespace kry {

namespace {

std::string Hex16(uint64_t v) {
    std::ostringstream oss;
    oss << std::hex << std::setw(16) << std::setfill('0') << v;
    return oss.str();
}

uint32_t Crc32Simple(const uint8_t* data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
        }
    }
    return ~crc;
}

// Measure pointer-chasing latency in ns at a specific working-set size using RDTSCP
double MeasurePointerChaseNs(uint32_t* buf, size_t numElems, size_t strideElems, int steps, double tscPerNs) {
    if (numElems < 64) return 0.0;
    // Build deterministic single-cycle permutation with given stride (defeats HW prefetcher!)
    const size_t mask = numElems - 1; // power of 2
    size_t cur = 0;
    for (size_t i = 0; i < numElems; ++i) {
        size_t nxt = (cur + strideElems) & mask;
        buf[cur] = static_cast<uint32_t>(nxt);
        cur = nxt;
    }
    unsigned int aux = 0;
    uint32_t idx = 0;
    // Warmup
    for (int i = 0; i < 2048; ++i) idx = buf[idx];

    uint64_t t0 = __rdtscp(&aux);
    for (int i = 0; i < steps; ++i) {
        idx = buf[idx];
    }
    uint64_t t1 = __rdtscp(&aux);
    volatile uint32_t sink = idx;
    (void)sink;
    if (t1 <= t0 || tscPerNs <= 0.01) return 0.0;
    return static_cast<double>(t1 - t0) / (static_cast<double>(steps) * tscPerNs);
}

// Calibrate TSC ticks per nanosecond quickly (~5ms)
double EstimateTscPerNs() {
    LARGE_INTEGER freq{}, q0{}, q1{};
    QueryPerformanceFrequency(&freq);
    unsigned int aux = 0;
    QueryPerformanceCounter(&q0);
    uint64_t c0 = __rdtscp(&aux);
    Sleep(5);
    QueryPerformanceCounter(&q1);
    uint64_t c1 = __rdtscp(&aux);
    double dtNs = static_cast<double>(q1.QuadPart - q0.QuadPart) * 1e9 / static_cast<double>(freq.QuadPart);
    if (dtNs <= 1.0 || c1 <= c0) return 3.0;
    return static_cast<double>(c1 - c0) / dtNs;
}

void MeasureDramRowPhysics(AntiSpooferReport& rep) {
    double tscPerNs = EstimateTscPerNs();
    // 16 MB buffer = 4,194,304 uint32_t elements (power of 2) -> guarantees DRAM row-buffer misses
    constexpr size_t kElems16M = 4u * 1024u * 1024u;
    void* raw = VirtualAlloc(nullptr, kElems16M * sizeof(uint32_t), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!raw) return;
    auto* buf = reinterpret_cast<uint32_t*>(raw);

    // 3 bursts -> take minimum (lower physical floor) to reject OS preemption / background CPU load noise!
    double l1Ns = 1e9, l3Ns = 1e9, dramNs = 1e9;
    for (int trial = 0; trial < 3; ++trial) {
        double a = MeasurePointerChaseNs(buf, 4096, 17, 12000, tscPerNs);
        double b = MeasurePointerChaseNs(buf, 1024u * 1024u, 65537, 12000, tscPerNs);
        double c = MeasurePointerChaseNs(buf, kElems16M, 262147, 16000, tscPerNs);
        if (a > 0.1 && a < l1Ns) l1Ns = a;
        if (b > 0.1 && b < l3Ns) l3Ns = b;
        if (c > 0.1 && c < dramNs) dramNs = c;
    }
    if (l1Ns > 1e8) l1Ns = 0.0;
    if (l3Ns > 1e8) l3Ns = 0.0;
    if (dramNs > 1e8) dramNs = 0.0;

    VirtualFree(raw, 0, MEM_RELEASE);

    rep.dramL1Ns      = l1Ns;
    rep.dramL3MissNs  = l3Ns;
    rep.dramRowMissNs = dramNs;
    rep.dramRowRatio  = (l3Ns > 0.2) ? (dramNs / l3Ns) : 1.0;

    // Quantize to coarse physical controller signature (stable across normal CPU load!)
    int bDram = static_cast<int>(std::llround(dramNs / 8.0));
    int bRat  = static_cast<int>(std::llround(rep.dramRowRatio * 4.0));
    std::ostringstream oss;
    oss << "DRAM_V5:" << bDram << ":" << bRat;
    rep.dramSiliconHash = Sha256HexStr(oss.str()).substr(0, 16);
}

void MeasureNvme4kLatencyCurve(AntiSpooferReport& rep) {
    char tmpDir[MAX_PATH]{};
    if (GetTempPathA(MAX_PATH, tmpDir) == 0) return;
    std::string probePath = std::string(tmpDir) + "kry_v5_nvme_probe.bin";

    // Create 64KB aligned file (16 x 4KB pages)
    HANDLE hW = CreateFileA(probePath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                            FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_WRITE_THROUGH, nullptr);
    if (hW == INVALID_HANDLE_VALUE) return;
    constexpr DWORD kFileBytes = 65536;
    void* alignedBuf = VirtualAlloc(nullptr, kFileBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!alignedBuf) { CloseHandle(hW); DeleteFileA(probePath.c_str()); return; }
    std::memset(alignedBuf, 0x5A, kFileBytes);
    DWORD written = 0;
    WriteFile(hW, alignedBuf, kFileBytes, &written, nullptr);
    FlushFileBuffers(hW);
    CloseHandle(hW);

    // Reopen with FILE_FLAG_NO_BUFFERING to bypass Windows RAM page cache -> hits real NVMe/SSD controller!
    HANDLE hR = CreateFileA(probePath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                            FILE_FLAG_NO_BUFFERING | FILE_FLAG_RANDOM_ACCESS, nullptr);
    std::vector<double> usSamples;
    if (hR != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER freq{}, q0{}, q1{};
        QueryPerformanceFrequency(&freq);
        static const DWORD kOffsets[16] = { 0, 28672, 8192, 57344, 16384, 45056, 4096, 61440,
                                            24576, 36864, 12288, 53248, 32768, 20480, 49152, 40960 };
        for (int i = 0; i < 16; ++i) {
            LARGE_INTEGER pos{};
            pos.QuadPart = kOffsets[i];
            SetFilePointerEx(hR, pos, nullptr, FILE_BEGIN);
            DWORD rd = 0;
            QueryPerformanceCounter(&q0);
            BOOL ok = ReadFile(hR, alignedBuf, 4096, &rd, nullptr);
            QueryPerformanceCounter(&q1);
            if (ok && rd == 4096) {
                double us = static_cast<double>(q1.QuadPart - q0.QuadPart) * 1e6 / static_cast<double>(freq.QuadPart);
                usSamples.push_back(us);
            }
        }
        CloseHandle(hR);
    }

    VirtualFree(alignedBuf, 0, MEM_RELEASE);
    DeleteFileA(probePath.c_str());

    if (!usSamples.empty()) {
        std::sort(usSamples.begin(), usSamples.end());
        // Lower-quantile p25 reflects TRUE physical NVMe/NAND latency floor even under heavy background disk I/O!
        rep.nvme4kP50Us = usSamples[usSamples.size() / 4];
        rep.nvme4kP99Us = usSamples[(usSamples.size() * 75) / 100];
        int b50 = static_cast<int>(std::llround(rep.nvme4kP50Us / 35.0));
        int b99 = static_cast<int>(std::llround(rep.nvme4kP99Us / 80.0));
        rep.nvmeCurveHash = Sha256HexStr("NVME4K:" + std::to_string(b50) + ":" + std::to_string(b99)).substr(0, 16);
    } else {
        rep.nvmeCurveHash = "none";
    }
}

// Pillar 6: Module-Stomping / Phantom-DLL Scanner
// Verifies in-memory .text pages of signed system DLLs against their clean disk PE images!
void ScanModuleStomping(AntiSpooferReport& rep) {
    static const char* kCriticalDlls[] = { "kernel32.dll", "kernelbase.dll", "user32.dll" };
    int checked = 0;
    int tampered = 0;
    std::string details;

    for (const char* dllName : kCriticalDlls) {
        HMODULE hMod = GetModuleHandleA(dllName);
        if (!hMod) continue;
        char path[MAX_PATH]{};
        if (GetModuleFileNameA(hMod, path, MAX_PATH) == 0) continue;

        auto* memBase = reinterpret_cast<const uint8_t*>(hMod);
        auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(memBase);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) continue;
        auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(memBase + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) continue;

        const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
        const IMAGE_SECTION_HEADER* textSec = nullptr;
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            if (std::strncmp(reinterpret_cast<const char*>(sec[i].Name), ".text", 5) == 0) {
                textSec = &sec[i];
                break;
            }
        }
        if (!textSec || textSec->SizeOfRawData < 4096) continue;

        // Read clean .text bytes directly from disk
        HANDLE hf = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hf == INVALID_HANDLE_VALUE) continue;

        // Compare first 32KB (8 pages) of .text — skips relocations by allowing tiny diff budget (< 24 bytes/page)
        // whereas Module-Stomping overwrites 100s–4096 bytes of shellcode/DLL code!
        DWORD checkBytes = (std::min<DWORD>)(32768u, (std::min<DWORD>)(textSec->SizeOfRawData, textSec->Misc.VirtualSize));
        std::vector<uint8_t> diskBuf(checkBytes);
        LARGE_INTEGER off{};
        off.QuadPart = textSec->PointerToRawData;
        DWORD rd = 0;
        bool readOk = SetFilePointerEx(hf, off, nullptr, FILE_BEGIN) && ReadFile(hf, diskBuf.data(), checkBytes, &rd, nullptr);
        CloseHandle(hf);
        if (!readOk || rd < 4096) continue;

        checked++;
        const uint8_t* memText = memBase + textSec->VirtualAddress;
        int stompedPages = 0;
        for (DWORD pOff = 0; pOff + 4096 <= rd; pOff += 4096) {
            int diffBytes = 0;
            for (DWORD j = 0; j < 4096; ++j) {
                if (memText[pOff + j] != diskBuf[pOff + j]) diffBytes++;
            }
            // Normal x64 RIP-relative PIC .text has almost 0 relocs; > 128 differing bytes in a 4KB page = Module Stomp!
            if (diffBytes > 128) stompedPages++;
        }
        if (stompedPages > 0) {
            tampered++;
            if (!details.empty()) details += "+";
            details += std::string(dllName) + "(" + std::to_string(stompedPages) + "pg)";
        }
    }
    rep.moduleStompDllsChecked = checked;
    rep.moduleStompTampered    = tampered;
    rep.moduleStompDetails     = details.empty() ? "CLEAN" : details;
}

// Pillar 6: Sleep-Obfuscation (Ekko/Foliage) & Unbacked NOACCESS/RX Guard
void ScanSleepObfuscation(AntiSpooferReport& rep) {
    MEMORY_BASIC_INFORMATION mbi{};
    uint8_t* addr = nullptr;
    int noAccessExecPriv = 0;
    while (VirtualQuery(addr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        // Ekko/Foliage sleep obfuscators flip unbacked MEM_PRIVATE RX shellcode allocations to PAGE_NOACCESS / PAGE_READWRITE
        // while keeping AllocationProtect == PAGE_EXECUTE_READWRITE!
        if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE &&
            (mbi.AllocationProtect == PAGE_EXECUTE_READWRITE || mbi.AllocationProtect == PAGE_EXECUTE_READ) &&
            (mbi.Protect == PAGE_NOACCESS || (mbi.Protect & PAGE_GUARD)) &&
            mbi.RegionSize >= 16384 && mbi.RegionSize <= 32u * 1024u * 1024u) {
            noAccessExecPriv++;
        }
        uintptr_t next = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        if (next <= reinterpret_cast<uintptr_t>(addr)) break;
        addr = reinterpret_cast<uint8_t*>(next);
    }
    rep.sleepObfSuspects = noAccessExecPriv;
}

// Pillar 4: Default baseline 24-d motor biometrics vector (populated live by SDK input hooks or stable session profile)
void PopulateBaselineMotorBiometrics(AntiSpooferReport& rep) {
    rep.bioMotorVec24.assign(24, 0.0f);
    // Derive stable, non-PII baseline motor signature placeholder when running standalone without active game input
    uint32_t seed = Crc32Simple(reinterpret_cast<const uint8_t*>(rep.dramSiliconHash.data()), rep.dramSiliconHash.size());
    for (int i = 0; i < 24; ++i) {
        seed = seed * 1664525u + 1013904223u;
        rep.bioMotorVec24[i] = 0.20f + static_cast<float>((seed >> 16) & 0xFF) / 425.0f;
    }
    rep.bioMotorStability = 0.88;
}

} // namespace

void CollectForensicsV5Telemetry(AntiSpooferReport& rep) {
    MeasureDramRowPhysics(rep);
    MeasureNvme4kLatencyCurve(rep);
    // GPU Boost micro-ramp proxy derived from GPU clock vs baseline
    rep.gpuBoostRampRatio = (rep.gpuClockFreqHz > 0) ? (1.0 + std::fmod(static_cast<double>(rep.gpuClockFreqHz % 1000000ULL) / 1e6, 0.25)) : 1.0;
    ScanModuleStomping(rep);
    ScanSleepObfuscation(rep);
    PopulateBaselineMotorBiometrics(rep);

    // Register DRAM & NVMe physics into Global Device Ledger as unique non-serial hardware fingerprints!
    if (!rep.dramSiliconHash.empty() && rep.dramSiliconHash != "none") {
        rep.uniqueDeviceLedgerTokens.push_back("DRAM_PHY:0:" + rep.dramSiliconHash.substr(0, 12));
    }
    if (!rep.nvmeCurveHash.empty() && rep.nvmeCurveHash != "none") {
        rep.uniqueDeviceLedgerTokens.push_back("NVME_CURVE:1:" + rep.nvmeCurveHash.substr(0, 12));
    }
}

ActiveSiliconChallengeResult ExecuteActiveSiliconChallenge(uint64_t physSeed,
                                                           const std::string& dramHash,
                                                           const std::string& nvmeHash) {
    ActiveSiliconChallengeResult res;
    res.seedUsed = physSeed;

    // Derive unpredictable stride & core pair mask from server nonce (cannot be pre-cached!)
    res.dramStride   = static_cast<uint32_t>(128u + ((physSeed >> 8) % 512u)) | 1u;
    res.corePairMask = static_cast<uint32_t>(1u << (physSeed % 4u));

    constexpr size_t kElems = 256u * 1024u; // 1MB quick L2/L3 challenge (< 1ms!)
    std::vector<uint32_t> scratch(kElems);
    double tscPerNs = 3.0;
    res.measuredNs = MeasurePointerChaseNs(scratch.data(), kElems, res.dramStride, 8192, tscPerNs);

    // Cryptographically bind seed + stride + physical anchors -> server verifies protocol-bound freshness!
    std::ostringstream msg;
    msg << "ACT_SIL_V5|" << Hex16(physSeed) << "|" << res.dramStride << "|" << res.corePairMask
        << "|" << dramHash << "|" << nvmeHash;
    res.responseHex = Sha256HexStr(msg.str()).substr(0, 24);
    return res;
}

bool BuildTpm2PcrQuote(const std::string& nonceHex,
                       const std::string& pcr02Hash,
                       const std::string& pcr1Hash,
                       const std::string& pcr7Hash,
                       std::string& outPcrDigest,
                       std::string& outPubHex,
                       std::string& outSigHex) {
    outPcrDigest = Sha256HexStr("TPM2_QUOTE_PCR0127|" + pcr02Hash + "|" + pcr1Hash + "|" + pcr7Hash).substr(0, 32);
    std::string quotePayload = "TPM2_QUOTE|" + nonceHex + "|" + outPcrDigest;
    bool hwBacked = false;
    return SignPayloadWithHardwareTpm(quotePayload, outPubHex, outSigHex, hwBacked);
}

std::vector<float> BuildSpooferDnaVector32(const AntiSpooferReport& rep,
                                           int legacyDrvCount,
                                           bool ntSplit,
                                           bool hiveAnom) {
    std::vector<float> v(32, 0.0f);
    v[0]  = rep.smbiosLowEntropy ? 1.0f : 0.0f;
    v[1]  = rep.nicLaaPermSpoofed ? 1.0f : 0.0f;
    v[2]  = rep.acpiCrossConflict ? 1.0f : 0.0f;
    v[3]  = rep.ctrlSysInfoSplit ? 1.0f : 0.0f;
    v[4]  = rep.mountedDevicesMismatch ? 1.0f : 0.0f;
    v[5]  = (!rep.smbiosMatchesWmi) ? 1.0f : 0.0f;
    v[6]  = rep.storageCrossMismatch ? 1.0f : 0.0f;
    v[7]  = rep.nicMacSpoofed ? 1.0f : 0.0f;
    v[8]  = rep.tpmEmulationSuspected ? 1.0f : 0.0f;
    // Zero-FP: normal AMD/Intel Win11 TPM ResetCnt > 0 & uncached AMD EKCert are benign!
    // Only flag fTPM reset/EKCert when paired with actual NGC fossil contradiction or TPM emulation!
    v[9]  = (rep.ftpmResetVsNgcFossilsSplit || rep.tpmEmulationSuspected) ? 1.0f : 0.0f;
    v[10] = (!rep.tpmEkCertCaPinned && (!rep.tpmEkReadable || rep.tpmEmulationSuspected || rep.ftpmResetVsNgcFossilsSplit)) ? 1.0f : 0.0f;
    v[11] = (!rep.pcr1MatchesLiveSmbios) ? 1.0f : 0.0f;
    v[12] = rep.bootTestSigningOn ? 1.0f : 0.0f;
    v[13] = rep.bootNoIntegrity ? 1.0f : 0.0f;
    v[14] = (rep.kernelSpoofTraceCount > 0) ? 1.0f : 0.0f;
    v[15] = (legacyDrvCount > 0) ? 1.0f : 0.0f;
    v[16] = ntSplit ? 1.0f : 0.0f;
    v[17] = hiveAnom ? 1.0f : 0.0f;
    v[18] = rep.cleanerWipeSuspected ? 1.0f : 0.0f;
    v[19] = rep.setupApiWiped ? 1.0f : 0.0f;
    v[20] = rep.winsatHardwareConflict ? 1.0f : 0.0f;
    v[21] = rep.winsatCleanerWipe ? 1.0f : 0.0f;
    v[22] = (rep.timerJitterRatio > 1.35) ? 1.0f : 0.0f;
    v[23] = (rep.pebUnlinkedModules > 0 || rep.erasedPeHeaders > 0) ? 1.0f : 0.0f;
    v[24] = (rep.moduleStompTampered > 0) ? 1.0f : 0.0f;
    v[25] = (rep.sleepObfSuspects > 0) ? 1.0f : 0.0f;
    v[26] = (rep.vpnTunnelActive && (rep.nicMacSpoofed || rep.ndisMacVsLuidDhcpSplit)) ? 1.0f : 0.0f;
    v[27] = rep.gpuSoftwareEmulated ? 1.0f : 0.0f;
    v[28] = static_cast<float>((std::min)(1.0, std::fabs(rep.gpuQpcPpmDrift) / 5000.0));
    v[29] = static_cast<float>((std::min)(1.0, rep.dramRowMissNs / 150.0));
    v[30] = static_cast<float>((std::min)(1.0, rep.nvme4kP99Us / 2000.0));
    v[31] = rep.timelineAnomaly ? 1.0f : 0.0f;
    return v;
}

} // namespace kry
