#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <winioctl.h>
#include <initguid.h>
#include <setupapi.h>
#include <devpkey.h>
#include <devguid.h>
#include <dxgi1_6.h>
#include <d3d11.h>
#include <d3dcompiler.h>
#include <tbs.h>
#include <intrin.h>

#include "silicon_abyss_v11.hpp"
#include "kry_crypto.hpp"
#include "kry_obf_strings.hpp"
#include "kry_decoy_labyrinth.hpp"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iomanip>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "silicon_abyss_v11_internal.hpp"

namespace kry {
namespace {

std::string HexBytes(const uint8_t* p, size_t n) {
    static const char* kHex = "0123456789abcdef";
    std::string out;
    out.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        out.push_back(kHex[p[i] >> 4]);
        out.push_back(kHex[p[i] & 0xF]);
    }
    return out;
}

std::string WideToUtf8Local(const std::wstring& w) {
    if (w.empty()) return {};
    int sz = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (sz <= 0) return {};
    std::string out(static_cast<size_t>(sz), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), sz, nullptr, nullptr);
    return out;
}

uint64_t FileTimeToUnixSec(const FILETIME& ft) {
    ULARGE_INTEGER uli{};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    constexpr uint64_t kEpochDiff = 116444736000000000ULL;
    if (uli.QuadPart < kEpochDiff) return 0;
    return (uli.QuadPart - kEpochDiff) / 10000000ULL;
}

std::string HashOrNone(const std::string& domain, const std::string& payload) {
    if (payload.empty()) return "none";
    return Sha256HexStr(domain + "|" + payload).substr(0, 24);
}

std::string CanonMacHex(const std::string& s) {
    std::string out;
    for (char c : s) {
        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
            out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        }
    }
    return out;
}

// =========================================================================
// 1. Real Direct3D 11 HLSL Compute Shader — GPU Silicon Micro-Timing PUF
// =========================================================================
void CollectGpuComputeSiliconPuf(AntiSpooferReport& rep) {
    HMODULE hD3d11 = LoadLibraryW(KRY_OBF_W(L"d3d11.dll").c_str());
    HMODULE hComp  = LoadLibraryW(KRY_OBF_W(L"d3dcompiler_47.dll").c_str());
    if (!hD3d11 || !hComp) {
        if (hD3d11) FreeLibrary(hD3d11);
        if (hComp) FreeLibrary(hComp);
        rep.v11GpuComputePufHash = "none";
        return;
    }

    using PFN_D3D11CreateDevice = HRESULT(WINAPI*)(IDXGIAdapter*, D3D_DRIVER_TYPE, HMODULE, UINT,
        const D3D_FEATURE_LEVEL*, UINT, UINT, ID3D11Device**, D3D_FEATURE_LEVEL*, ID3D11DeviceContext**);
    using PFN_D3DCompile = HRESULT(WINAPI*)(LPCVOID, SIZE_T, LPCSTR, const D3D_SHADER_MACRO*,
        ID3DInclude*, LPCSTR, LPCSTR, UINT, UINT, ID3DBlob**, ID3DBlob**);

    auto pCreateDev = reinterpret_cast<PFN_D3D11CreateDevice>(GetProcAddress(hD3d11, KRY_OBF_A("D3D11CreateDevice").c_str()));
    auto pCompile   = reinterpret_cast<PFN_D3DCompile>(GetProcAddress(hComp, KRY_OBF_A("D3DCompile").c_str()));
    if (!pCreateDev || !pCompile) {
        FreeLibrary(hD3d11);
        FreeLibrary(hComp);
        rep.v11GpuComputePufHash = "none";
        return;
    }

    ID3D11Device* dev = nullptr;
    ID3D11DeviceContext* ctx = nullptr;
    D3D_FEATURE_LEVEL flReq[2] = { D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0 };
    D3D_FEATURE_LEVEL flOut = D3D_FEATURE_LEVEL_11_0;
    HRESULT hr = pCreateDev(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0, flReq, 2, D3D11_SDK_VERSION, &dev, &flOut, &ctx);
    if (FAILED(hr) || !dev || !ctx) {
        FreeLibrary(hD3d11);
        FreeLibrary(hComp);
        rep.v11GpuComputePufHash = "none";
        return;
    }

    // Compact HLSL Compute Shader with 3 orthogonal silicon micro-kernels:
    //   mode=0: FMA + transcendental ALU chain (tests SM SFU/FMA pipeline & boost slope)
    //   mode=1: groupshared bank-stride reduction (tests L1/shared-memory bank latency)
    //   mode=2: strided UAV memory scatter/gather (tests L2/VRAM controller latency)
    auto obfHlslSrc = KRY_OBF_A(R"HLSL(
        RWStructuredBuffer<float> gOut : register(u0);
        cbuffer Params : register(b0) { uint mode; uint iters; uint pad0; uint pad1; };
        groupshared float sMem[128];
        [numthreads(64, 1, 1)]
        void CSMain(uint3 dtid : SV_DispatchThreadID, uint3 gtid : SV_GroupThreadID) {
            float acc = asfloat(0x3f800001u + dtid.x);
            if (mode == 0) {
                [loop] for (uint i = 0; i < iters; ++i) {
                    acc = mad(acc, 1.00013f, sin(acc * 0.73f) + 0.00037f);
                }
            } else if (mode == 1) {
                sMem[gtid.x] = acc;
                sMem[gtid.x + 64] = acc * 0.5f;
                GroupMemoryBarrierWithGroupSync();
                [loop] for (uint i = 0; i < iters; ++i) {
                    uint idx = (gtid.x * 7u + i * 13u) & 127u;
                    acc = mad(sMem[idx], 0.9997f, acc * 0.5f);
                    sMem[(idx + 17u) & 127u] = acc;
                }
            } else {
                uint idx = dtid.x & 4095u;
                [loop] for (uint i = 0; i < iters; ++i) {
                    idx = (idx * 2654435761u + 17u) & 4095u;
                    acc = mad(gOut[idx], 0.9991f, acc * 0.25f + 0.01f);
                }
            }
            gOut[dtid.x & 4095u] = acc;
        }
    )HLSL");

    ID3DBlob* csBlob = nullptr;
    ID3DBlob* errBlob = nullptr;
    auto obfHlslName = KRY_OBF_A("kry_puf.hlsl");
    auto obfEntry    = KRY_OBF_A("CSMain");
    auto obfTarget   = KRY_OBF_A("cs_5_0");
    hr = pCompile(obfHlslSrc.c_str(), std::strlen(obfHlslSrc.c_str()), obfHlslName.c_str(), nullptr, nullptr, obfEntry.c_str(), obfTarget.c_str(),
                  D3DCOMPILE_OPTIMIZATION_LEVEL3, 0, &csBlob, &errBlob);
    if (errBlob) errBlob->Release();

    ID3D11ComputeShader* cs = nullptr;
    if (SUCCEEDED(hr) && csBlob) {
        hr = dev->CreateComputeShader(csBlob->GetBufferPointer(), csBlob->GetBufferSize(), nullptr, &cs);
    }
    if (csBlob) csBlob->Release();

    if (SUCCEEDED(hr) && cs) {
        D3D11_BUFFER_DESC uavBufDesc{};
        uavBufDesc.ByteWidth = 4096 * sizeof(float);
        uavBufDesc.Usage = D3D11_USAGE_DEFAULT;
        uavBufDesc.BindFlags = D3D11_BIND_UNORDERED_ACCESS;
        uavBufDesc.MiscFlags = D3D11_RESOURCE_MISC_BUFFER_STRUCTURED;
        uavBufDesc.StructureByteStride = sizeof(float);
        std::vector<float> initData(4096, 1.0f);
        D3D11_SUBRESOURCE_DATA initSub{ initData.data(), 0, 0 };
        ID3D11Buffer* uavBuf = nullptr;
        ID3D11UnorderedAccessView* uav = nullptr;

        D3D11_BUFFER_DESC cbDesc{};
        cbDesc.ByteWidth = 16;
        cbDesc.Usage = D3D11_USAGE_DYNAMIC;
        cbDesc.BindFlags = D3D11_BIND_CONSTANT_BUFFER;
        cbDesc.CPUAccessFlags = D3D11_CPU_ACCESS_WRITE;
        ID3D11Buffer* cbBuf = nullptr;

        D3D11_QUERY_DESC qDisjDesc{ D3D11_QUERY_TIMESTAMP_DISJOINT, 0 };
        D3D11_QUERY_DESC qTsDesc{ D3D11_QUERY_TIMESTAMP, 0 };
        ID3D11Query* qDisj = nullptr;
        ID3D11Query* qStart = nullptr;
        ID3D11Query* qEnd = nullptr;

        if (SUCCEEDED(dev->CreateBuffer(&uavBufDesc, &initSub, &uavBuf)) &&
            SUCCEEDED(dev->CreateUnorderedAccessView(uavBuf, nullptr, &uav)) &&
            SUCCEEDED(dev->CreateBuffer(&cbDesc, nullptr, &cbBuf)) &&
            SUCCEEDED(dev->CreateQuery(&qDisjDesc, &qDisj)) &&
            SUCCEEDED(dev->CreateQuery(&qTsDesc, &qStart)) &&
            SUCCEEDED(dev->CreateQuery(&qTsDesc, &qEnd))) {

            auto measureModeUs = [&](uint32_t mode, uint32_t iters, uint64_t& outFreq) -> double {
                double bestUs = 1e9;
                for (int burst = 0; burst < 3; ++burst) {
                    D3D11_MAPPED_SUBRESOURCE mapped{};
                    if (SUCCEEDED(ctx->Map(cbBuf, 0, D3D11_MAP_WRITE_DISCARD, 0, &mapped))) {
                        uint32_t params[4] = { mode, iters, 0, 0 };
                        std::memcpy(mapped.pData, params, sizeof(params));
                        ctx->Unmap(cbBuf, 0);
                    }
                    ctx->CSSetShader(cs, nullptr, 0);
                    ctx->CSSetUnorderedAccessViews(0, 1, &uav, nullptr);
                    ctx->CSSetConstantBuffers(0, 1, &cbBuf);

                    ctx->Begin(qDisj);
                    ctx->End(qStart);
                    ctx->Dispatch(512, 1, 1);
                    ctx->End(qEnd);
                    ctx->End(qDisj);
                    ctx->Flush();

                    D3D11_QUERY_DATA_TIMESTAMP_DISJOINT disj{};
                    uint64_t t0 = 0, t1 = 0;
                    int spins = 0;
                    while (ctx->GetData(qDisj, &disj, sizeof(disj), 0) == S_FALSE && spins++ < 5000) Sleep(0);
                    spins = 0;
                    while (ctx->GetData(qStart, &t0, sizeof(t0), 0) == S_FALSE && spins++ < 5000) Sleep(0);
                    spins = 0;
                    while (ctx->GetData(qEnd, &t1, sizeof(t1), 0) == S_FALSE && spins++ < 5000) Sleep(0);
                    if (!disj.Disjoint && disj.Frequency > 0 && t1 >= t0) {
                        outFreq = disj.Frequency;
                        double us = (static_cast<double>(t1 - t0) * 1e6) / static_cast<double>(disj.Frequency);
                        if (us > 0.05 && us < bestUs) bestUs = us;
                    }
                }
                return (bestUs < 1e8) ? bestUs : 0.0;
            };

            uint64_t freqHz = 0;
            // Warmup dispatch so GPU wakes from idle P-state; larger iter counts avoid single-tick WDDM timestamp collapse!
            measureModeUs(0, 256, freqHz);
            double aluUs    = measureModeUs(0, 1024, freqHz);
            double bankUs   = measureModeUs(1, 768, freqHz);
            double strideUs = measureModeUs(2, 512, freqHz);

            if (aluUs > 0.1 && bankUs > 0.1 && strideUs > 0.1 && freqHz > 0) {
                rep.v11GpuComputeActive = true;
                rep.v11GpuTimestampFreqHz = freqHz;
                rep.v11GpuAluBankRatio = aluUs / bankUs;
                rep.v11GpuStrideRatio  = strideUs / aluUs;
                // Coarse-quantized ratio bucket so same physical GPU stays invariant across thermal jitter
                int bAlu = static_cast<int>(std::llround(rep.v11GpuAluBankRatio * 2.0));
                int bStr = static_cast<int>(std::llround(rep.v11GpuStrideRatio * 2.0));
                std::ostringstream os;
                os << "D3D11_PUF|fl=" << std::hex << flOut << std::dec
                   << "|freqMHz=" << (freqHz / 1000000ULL)
                   << "|bAlu=" << bAlu << "|bStr=" << bStr;
                rep.v11GpuComputePufHash = HashOrNone("v11gpupuf", os.str());
            }
        }
        if (qEnd) qEnd->Release();
        if (qStart) qStart->Release();
        if (qDisj) qDisj->Release();
        if (cbBuf) cbBuf->Release();
        if (uav) uav->Release();
        if (uavBuf) uavBuf->Release();
        cs->Release();
    }

    ctx->Release();
    dev->Release();
    FreeLibrary(hD3d11);
    FreeLibrary(hComp);
    if (rep.v11GpuComputePufHash.empty()) rep.v11GpuComputePufHash = "none";
}

// =========================================================================
// 2. Extended CPUID + BIOS Microcode Revision + Core-to-Core Atomic Matrix
// =========================================================================
double MeasureAtomicPingPongNs(DWORD coreA, DWORD coreB, int rounds) {
    std::atomic<int> turn{ 0 };
    std::atomic<bool> ready{ false };
    std::atomic<bool> go{ false };

    std::thread worker([&]() {
        SetThreadAffinityMask(GetCurrentThread(), (1ULL << coreB));
        ready.store(true, std::memory_order_release);
        while (!go.load(std::memory_order_acquire)) {}
        for (int i = 0; i < rounds; ++i) {
            while (turn.load(std::memory_order_acquire) != 1) { _mm_pause(); }
            turn.store(0, std::memory_order_release);
        }
    });

    DWORD_PTR oldAff = SetThreadAffinityMask(GetCurrentThread(), (1ULL << coreA));
    while (!ready.load(std::memory_order_acquire)) { Sleep(0); }

    LARGE_INTEGER freq{}, t0{}, t1{};
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);
    go.store(true, std::memory_order_release);
    for (int i = 0; i < rounds; ++i) {
        turn.store(1, std::memory_order_release);
        while (turn.load(std::memory_order_acquire) != 0) { _mm_pause(); }
    }
    QueryPerformanceCounter(&t1);
    if (oldAff != 0) SetThreadAffinityMask(GetCurrentThread(), oldAff);
    worker.join();

    double sec = static_cast<double>(t1.QuadPart - t0.QuadPart) / static_cast<double>(freq.QuadPart);
    return (sec * 1e9) / (static_cast<double>(rounds) * 2.0);
}

void CollectCpuMicroarchAndCoreMatrix(AntiSpooferReport& rep) {
    std::ostringstream arch;
    int r[4]{};
    __cpuid(r, 0);
    int maxLeaf = r[0];
    arch << "max=" << maxLeaf;
    if (maxLeaf >= 1) {
        __cpuid(r, 1);
        arch << "|l1=" << std::hex << r[0] << ":" << (r[1] & 0x00FFFFFF) << ":" << r[2] << ":" << r[3];
    }
    if (maxLeaf >= 0x0D) {
        __cpuidex(r, 0x0D, 0);
        arch << "|xsave=" << r[0] << ":" << r[2] << ":" << r[3];
    }
    if (maxLeaf >= 0x15) {
        __cpuid(r, 0x15);
        arch << "|xtal=" << r[0] << ":" << r[1] << ":" << r[2];
    }
    if (maxLeaf >= 0x16) {
        __cpuid(r, 0x16);
        arch << "|mhz=" << r[0] << ":" << r[1] << ":" << r[2];
    }
    __cpuid(r, 0x80000000);
    unsigned maxExt = static_cast<unsigned>(r[0]);
    if (maxExt >= 0x80000008u) {
        __cpuid(r, 0x80000008);
        arch << "|addr=" << r[0] << ":" << r[2];
    }

    // Exact cache hierarchy geometry via GetLogicalProcessorInformationEx(RelationCache)
    DWORD len = 0;
    GetLogicalProcessorInformationEx(RelationCache, nullptr, &len);
    if (len > 0) {
        std::vector<uint8_t> buf(len);
        if (GetLogicalProcessorInformationEx(RelationCache, reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(buf.data()), &len)) {
            int l1c = 0, l2c = 0, l3c = 0;
            uint32_t l1sz = 0, l2sz = 0, l3sz = 0;
            size_t off = 0;
            while (off + sizeof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX) <= len) {
                auto* info = reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(buf.data() + off);
                if (info->Size == 0) break;
                if (info->Relationship == RelationCache) {
                    if (info->Cache.Level == 1) { l1c++; l1sz = info->Cache.CacheSize; }
                    else if (info->Cache.Level == 2) { l2c++; l2sz = info->Cache.CacheSize; }
                    else if (info->Cache.Level == 3) { l3c++; l3sz = info->Cache.CacheSize; }
                }
                off += info->Size;
            }
            arch << std::dec << "|cache=" << l1c << "x" << l1sz << "," << l2c << "x" << l2sz << "," << l3c << "x" << l3sz;
        }
    }

    // BIOS/AGESA/Intel MCU Microcode Patch Revision from Registry!
    HKEY hCpu = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, KRY_OBF_W(L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0").c_str(), 0, KEY_READ, &hCpu) == ERROR_SUCCESS) {
        uint8_t ucode[32]{};
        DWORD uSz = sizeof(ucode);
        if (RegQueryValueExW(hCpu, KRY_OBF_W(L"Update Revision").c_str(), nullptr, nullptr, ucode, &uSz) == ERROR_SUCCESS && uSz > 0) {
            arch << "|ucode=" << HexBytes(ucode, uSz);
        }
        DWORD prevSz = sizeof(ucode);
        if (RegQueryValueExW(hCpu, KRY_OBF_W(L"Previous Update Revision").c_str(), nullptr, nullptr, ucode, &prevSz) == ERROR_SUCCESS && prevSz > 0) {
            arch << "|pucode=" << HexBytes(ucode, prevSz);
        }
        RegCloseKey(hCpu);
    }
    rep.v11CpuMicrocodeArchHash = HashOrNone("v11cpumcu", arch.str());

    // Core-to-Core Atomic Cache Interconnect Matrix (pinned threads, 3-burst min -> thermal/load robust!)
    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    DWORD nProcs = si.dwNumberOfProcessors;
    if (nProcs >= 2) {
        DWORD farCore = (std::min<DWORD>)(nProcs - 1, 63);
        double bestSmt = 1e9, bestFar = 1e9;
        for (int b = 0; b < 3; ++b) {
            bestSmt = (std::min)(bestSmt, MeasureAtomicPingPongNs(0, 1, 1500));
            bestFar = (std::min)(bestFar, MeasureAtomicPingPongNs(0, farCore, 1500));
        }
        rep.v11CoreSmtPingNs = bestSmt;
        rep.v11CoreFarPingNs = bestFar;
        double ratio = (bestSmt > 0.5) ? (bestFar / bestSmt) : 1.0;
        std::ostringstream cm;
        cm << "n=" << nProcs << "|r=" << static_cast<int>(std::llround(ratio * 2.0))
           << "|fB=" << static_cast<int>(std::llround(bestFar / 15.0));
        rep.v11CoreMatrixHash = HashOrNone("v11coremtx", cm.str());
    } else {
        rep.v11CoreMatrixHash = "none";
    }
}

// =========================================================================
// 3. Raw Firmware Archaeology (Non-Serial SMBIOS Struct + ACPI OEM/BGRT/FPDT/TPM2)
// =========================================================================
void CollectRawFirmwareArchaeology(AntiSpooferReport& rep) {
    // 3a) Raw SMBIOS ('RSMB') — hash ONLY non-serial structural invariants across Types 0,4,7,8,9,17,19,32,41!
    UINT rsmbSz = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
    if (rsmbSz > 8 && rsmbSz < 512 * 1024) {
        std::vector<uint8_t> raw(rsmbSz);
        if (GetSystemFirmwareTable('RSMB', 0, raw.data(), rsmbSz) == rsmbSz) {
            std::ostringstream st;
            st << "ver=" << static_cast<int>(raw[1]) << "." << static_cast<int>(raw[2]) << "|";
            size_t pos = 8; // skip RawSMBIOSData header
            int t8Cnt = 0, t9Cnt = 0, t17Cnt = 0, t41Cnt = 0;
            while (pos + 4 <= raw.size()) {
                uint8_t type = raw[pos];
                uint8_t len  = raw[pos + 1];
                if (len < 4 || pos + len > raw.size()) break;
                if (type == 127) break;
                if (type == 0 && len >= 18) {
                    // BIOS ROM size & characteristics (skipping vendor string indices)
                    st << "t0:" << static_cast<int>(raw[pos + 9]) << ":" << HexBytes(raw.data() + pos + 10, 8) << ";";
                } else if (type == 4 && len >= 26) {
                    // Processor type, family, voltage, ext clock, max speed (non-serial!)
                    st << "t4:" << static_cast<int>(raw[pos + 5]) << ":" << static_cast<int>(raw[pos + 6])
                       << ":" << HexBytes(raw.data() + pos + 17, 7) << ";";
                } else if (type == 7 && len >= 19) {
                    // Cache configuration & SRAM type
                    st << "t7:" << HexBytes(raw.data() + pos + 5, 10) << ";";
                } else if (type == 8) {
                    t8Cnt++;
                } else if (type == 9 && len >= 13) {
                    t9Cnt++;
                    st << "t9:" << static_cast<int>(raw[pos + 5]) << ":" << static_cast<int>(raw[pos + 6]) << ";";
                } else if (type == 17 && len >= 23) {
                    // Memory Device FormFactor, Size, Speed, DataWidth, TotalWidth, Type (skipping Serial/AssetTag!)
                    t17Cnt++;
                    st << "t17:" << HexBytes(raw.data() + pos + 8, 7) << ":" << HexBytes(raw.data() + pos + 18, 5) << ";";
                } else if (type == 19 && len >= 15) {
                    // Memory Array Mapped Address range
                    st << "t19:" << HexBytes(raw.data() + pos + 4, 11) << ";";
                } else if (type == 41 && len >= 11) {
                    t41Cnt++;
                    st << "t41:" << static_cast<int>(raw[pos + 5]) << ":" << HexBytes(raw.data() + pos + 7, 4) << ";";
                }
                // Advance past formatted area + double-NUL string section
                size_t p = pos + len;
                while (p + 1 < raw.size() && !(raw[p] == 0 && raw[p + 1] == 0)) ++p;
                pos = p + 2;
            }
            st << "|cnt=" << t8Cnt << "," << t9Cnt << "," << t17Cnt << "," << t41Cnt;
            rep.v11SmbiosStructHash = HashOrNone("v11smbiosstruct", st.str());
        }
    }
    if (rep.v11SmbiosStructHash.empty()) rep.v11SmbiosStructHash = "none";

    // 3b) Raw ACPI ('ACPI') Table Header Archaeology (OEMID + OEMTableID + OEMRev + CreatorID + Len + BGRT/FPDT/TPM2/DMAR/SSDT)
    UINT enumSz = EnumSystemFirmwareTables('ACPI', nullptr, 0);
    if (enumSz >= 4 && enumSz < 64 * 1024) {
        std::vector<DWORD> ids(enumSz / 4);
        UINT got = EnumSystemFirmwareTables('ACPI', ids.data(), enumSz);
        size_t nTabs = got / 4;
        std::vector<std::string> entries;
        int ssdtCount = 0;
        bool hasTpm2 = false;
        std::set<DWORD> inspected;

        for (size_t i = 0; i < nTabs; ++i) {
            DWORD sig = ids[i];
            char tag[5]{};
            std::memcpy(tag, &sig, 4);
            std::string tagStr(tag, 4);
            if (tagStr == "SSDT") ssdtCount++;
            if (tagStr == "TPM2") hasTpm2 = true;
            if (inspected.count(sig)) continue;
            inspected.insert(sig);

            if (tagStr == "FACP" || tagStr == "APIC" || tagStr == "MCFG" || tagStr == "HPET" ||
                tagStr == "BGRT" || tagStr == "FPDT" || tagStr == "TPM2" || tagStr == "DMAR" ||
                tagStr == "IVRS" || tagStr == "SSDT" || tagStr == "WSMT" || tagStr == "LPIT") {
                UINT tSz = GetSystemFirmwareTable('ACPI', sig, nullptr, 0);
                if (tSz >= 36 && tSz < 512 * 1024) {
                    std::vector<uint8_t> tb(tSz);
                    if (GetSystemFirmwareTable('ACPI', sig, tb.data(), tSz) == tSz) {
                        // Standard 36-byte ACPI SDT header: [0..3]Sig [4..7]Len [8]Rev [10..15]OEMID [16..23]OEMTableID [24..27]OEMRev [28..31]CreatorID [32..35]CreatorRev
                        std::string oemId(reinterpret_cast<char*>(tb.data() + 10), 6);
                        std::string oemTab(reinterpret_cast<char*>(tb.data() + 16), 8);
                        uint32_t oemRev = 0, crRev = 0;
                        std::memcpy(&oemRev, tb.data() + 24, 4);
                        std::memcpy(&crRev, tb.data() + 32, 4);
                        std::ostringstream e;
                        e << tagStr << ":" << tSz << ":" << static_cast<int>(tb[8])
                          << ":" << oemId << ":" << oemTab << ":" << std::hex << oemRev << ":" << crRev;
                        if (tagStr == "BGRT" && tSz >= 56) {
                            // BGRT OEM Boot Logo image offset X/Y (stable motherboard BIOS graphic!)
                            uint32_t bx = 0, by = 0;
                            std::memcpy(&bx, tb.data() + 48, 4);
                            std::memcpy(&by, tb.data() + 52, 4);
                            e << ":bgrt=" << std::dec << bx << "x" << by;
                        }
                        entries.push_back(e.str());
                    }
                }
            }
        }
        std::sort(entries.begin(), entries.end());
        std::ostringstream all;
        all << "n=" << nTabs << "|ssdt=" << ssdtCount << "|tpm2=" << (hasTpm2 ? 1 : 0) << "|";
        for (const auto& s : entries) all << s << ";";
        rep.v11AcpiHasTpm2Table = hasTpm2;
        rep.v11AcpiSsdtCount = ssdtCount;
        rep.v11AcpiFirmwareHash = HashOrNone("v11acpifw", all.str());
    }
    if (rep.v11AcpiFirmwareHash.empty()) rep.v11AcpiFirmwareHash = "none";
}

// =========================================================================
// 4. Direct Ring-3 Raw TBS TPM2_GetCapability (0x0000017A) Hardware Caps
// =========================================================================
uint32_t ReadBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8)  | static_cast<uint32_t>(p[3]);
}

void CollectRawTbsTpm2Capabilities(AntiSpooferReport& rep) {
    TBS_CONTEXT_PARAMS2 params{};
    params.version = TBS_CONTEXT_VERSION_TWO;
    params.includeTpm20 = 1;
    TBS_HCONTEXT hCtx = nullptr;
    if (Tbsi_Context_Create(reinterpret_cast<PCTBS_CONTEXT_PARAMS>(&params), &hCtx) != TBS_SUCCESS || !hCtx) {
        rep.v11TpmCapHash = "none";
        return;
    }

    // TPM2_GetCapability(capability = TPM_CAP_TPM_PROPERTIES (6), property = PT_FIXED (0x100), propertyCount = 32)
    uint8_t cmd[22] = {
        0x80, 0x01,             // TPM_ST_NO_SESSIONS
        0x00, 0x00, 0x00, 0x16, // commandSize = 22
        0x00, 0x00, 0x01, 0x7A, // TPM_CC_GetCapability
        0x00, 0x00, 0x00, 0x06, // TPM_CAP_TPM_PROPERTIES
        0x00, 0x00, 0x01, 0x00, // PT_FIXED (0x00000100)
        0x00, 0x00, 0x00, 0x20  // propertyCount = 32
    };
    uint8_t resp[1024]{};
    UINT32 respLen = sizeof(resp);
    if (Tbsip_Submit_Command(hCtx, TBS_COMMAND_LOCALITY_ZERO, TBS_COMMAND_PRIORITY_NORMAL,
                             cmd, sizeof(cmd), resp, &respLen) == TBS_SUCCESS && respLen >= 19) {
        uint32_t rc = ReadBe32(resp + 6);
        if (rc == 0) {
            uint32_t cnt = ReadBe32(resp + 15);
            std::ostringstream capStr;
            std::string vendorStr;
            uint32_t fw1 = 0, fw2 = 0, mfg = 0;
            size_t off = 19;
            for (uint32_t i = 0; i < cnt && off + 8 <= respLen; ++i, off += 8) {
                uint32_t prop = ReadBe32(resp + off);
                uint32_t val  = ReadBe32(resp + off + 4);
                capStr << std::hex << prop << "=" << val << ";";
                if (prop == 0x105) mfg = val;
                if (prop >= 0x106 && prop <= 0x109) {
                    for (int s = 24; s >= 0; s -= 8) {
                        char ch = static_cast<char>((val >> s) & 0xFF);
                        if (ch >= 32 && ch <= 126) vendorStr.push_back(ch);
                    }
                }
                if (prop == 0x10B) fw1 = val;
                if (prop == 0x10C) fw2 = val;
            }
            if (vendorStr.empty() && mfg != 0) {
                for (int s = 24; s >= 0; s -= 8) {
                    char ch = static_cast<char>((mfg >> s) & 0xFF);
                    if (ch >= 32 && ch <= 126) vendorStr.push_back(ch);
                }
            }
            rep.v11TpmCapVendorStr = vendorStr.empty() ? "UNKNOWN" : vendorStr;
            std::ostringstream fws;
            fws << ((fw1 >> 16) & 0xFFFF) << "." << (fw1 & 0xFFFF) << "." << ((fw2 >> 16) & 0xFFFF) << "." << (fw2 & 0xFFFF);
            rep.v11TpmCapFwVer = fws.str();
            rep.v11TpmCapHash = HashOrNone("v11tpmcap", capStr.str());
        }
    }
    Tbsip_Context_Close(hCtx);
    if (rep.v11TpmCapHash.empty()) rep.v11TpmCapHash = "none";
}

// =========================================================================
// 5. DXGI_OUTPUT_DESC1 Factory Panel Colorimetry + QueryDisplayConfig Rational Refresh
// =========================================================================

} // namespace

void CollectSiliconAbyssV11(AntiSpooferReport& rep, const AttestationStatus& att) {
    (void)kry::decoy::InvokeDecoyLabyrinthGuard(static_cast<uint64_t>(GetTickCount64()));
    CollectGpuComputeSiliconPuf(rep);
    CollectCpuMicroarchAndCoreMatrix(rep);
    CollectRawFirmwareArchaeology(rep);
    CollectRawTbsTpm2Capabilities(rep);
    abyss_detail::CollectDisplayColorimetryAndRationalTiming(rep);
    abyss_detail::CollectBluetoothAndPcieSubsysGenealogy(rep);
    abyss_detail::CollectMultiDriveStorageGeometry(rep);
    abyss_detail::CollectDhcpv6DuidAndNetGraveyard(rep);
    abyss_detail::CollectOsArchaeologyAnd7WayChronology(rep, att);
}

} // namespace kry
