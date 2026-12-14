#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "silicon_anchors.hpp"
#include "kry_crypto.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <Windows.h>
#include <winsvc.h>
#include "kry_obf_strings.hpp"
#include <winioctl.h>
#include <Psapi.h>
#include <wincrypt.h>
#include <d3d11.h>
#include <d3dcompiler.h>
#include <dxgi.h>
#include <SetupAPI.h>
#include <physicalmonitorenumerationapi.h>
#include <lowlevelmonitorconfigurationapi.h>
#include <wlanapi.h>
#include <intrin.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cmath>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace kry {

namespace {

std::string WideToUtf8Local(const std::wstring& w) {
    if (w.empty()) return {};
    int sz = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (sz <= 0) return {};
    std::string out(sz, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), out.data(), sz, nullptr, nullptr);
    return out;
}

std::string ToLowerLocal(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool WaitQueryData(ID3D11DeviceContext* ctx, ID3D11Query* q, void* data, UINT size) {
    for (int i = 0; i < 400; ++i) {
        HRESULT hr = ctx->GetData(q, data, size, 0);
        if (hr == S_OK) return true;
        if (hr != S_FALSE) return false;
        Sleep(1);
    }
    return false;
}

} // namespace

void MeasureGpuSiliconSkew(AntiSpooferReport& out) {
    HMODULE hD3d11 = LoadLibraryW(KRY_OBF_W(L"d3d11.dll").c_str());
    HMODULE hComp  = LoadLibraryW(KRY_OBF_W(L"d3dcompiler_47.dll").c_str());
    if (!hD3d11 || !hComp) {
        if (hComp) FreeLibrary(hComp);
        if (hD3d11) FreeLibrary(hD3d11);
        return;
    }

    auto pCreateDev = reinterpret_cast<PFN_D3D11_CREATE_DEVICE>(GetProcAddress(hD3d11, KRY_OBF_A("D3D11CreateDevice").c_str()));
    auto pCompile   = reinterpret_cast<pD3DCompile>(GetProcAddress(hComp, KRY_OBF_A("D3DCompile").c_str()));
    if (!pCreateDev || !pCompile) {
        FreeLibrary(hComp);
        FreeLibrary(hD3d11);
        return;
    }

    ID3D11Device* dev = nullptr;
    ID3D11DeviceContext* ctx = nullptr;
    D3D_FEATURE_LEVEL fl = D3D_FEATURE_LEVEL_11_0;
    HRESULT hr = pCreateDev(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0, &fl, 1,
                            D3D11_SDK_VERSION, &dev, nullptr, &ctx);
    if (FAILED(hr) || !dev || !ctx) {
        if (dev) dev->Release();
        if (ctx) ctx->Release();
        FreeLibrary(hComp);
        FreeLibrary(hD3d11);
        return;
    }

    // Check adapter vendor (detect Microsoft Basic Render / virtual GPU 0x1414)
    IDXGIDevice* dxgiDev = nullptr;
    if (SUCCEEDED(dev->QueryInterface(__uuidof(IDXGIDevice), reinterpret_cast<void**>(&dxgiDev))) && dxgiDev) {
        IDXGIAdapter* adap = nullptr;
        if (SUCCEEDED(dxgiDev->GetAdapter(&adap)) && adap) {
            DXGI_ADAPTER_DESC desc{};
            if (SUCCEEDED(adap->GetDesc(&desc))) {
                if (desc.VendorId == 0x1414u) out.gpuSoftwareEmulated = true;
            }
            adap->Release();
        }
        dxgiDev->Release();
    }

    auto obfHlsl = KRY_OBF_A(
        "RWStructuredBuffer<uint> OutBuf : register(u0);\n"
        "[numthreads(64, 1, 1)]\n"
        "void CSMain(uint3 tid : SV_DispatchThreadID) {\n"
        "    uint x = tid.x * 2654435761u + 1u;\n"
        "    [loop] for (uint i = 0; i < 256u; ++i) {\n"
        "        x = (x ^ (x >> 13)) * 0x85ebca6bu;\n"
        "        x = (x ^ (x >> 15)) * 0xc2b2ae35u + i;\n"
        "    }\n"
        "    OutBuf[tid.x & 4095u] = x;\n"
        "}\n");

    ID3DBlob* csBlob = nullptr;
    ID3DBlob* errBlob = nullptr;
    auto obfName = KRY_OBF_A("kry_gpu_skew");
    auto obfEnt  = KRY_OBF_A("CSMain");
    auto obfTgt  = KRY_OBF_A("cs_5_0");
    hr = pCompile(obfHlsl.c_str(), std::strlen(obfHlsl.c_str()), obfName.c_str(), nullptr, nullptr, obfEnt.c_str(), obfTgt.c_str(), 0, 0, &csBlob, &errBlob);
    if (errBlob) errBlob->Release();

    ID3D11ComputeShader* cs = nullptr;
    if (SUCCEEDED(hr) && csBlob) {
        hr = dev->CreateComputeShader(csBlob->GetBufferPointer(), csBlob->GetBufferSize(), nullptr, &cs);
    }
    if (csBlob) csBlob->Release();

    if (FAILED(hr) || !cs) {
        if (cs) cs->Release();
        ctx->Release();
        dev->Release();
        FreeLibrary(hComp);
        FreeLibrary(hD3d11);
        return;
    }

    D3D11_BUFFER_DESC bd{};
    bd.ByteWidth = 4096 * sizeof(uint32_t);
    bd.Usage = D3D11_USAGE_DEFAULT;
    bd.BindFlags = D3D11_BIND_UNORDERED_ACCESS;
    bd.MiscFlags = D3D11_RESOURCE_MISC_BUFFER_STRUCTURED;
    bd.StructureByteStride = sizeof(uint32_t);

    ID3D11Buffer* buf = nullptr;
    ID3D11UnorderedAccessView* uav = nullptr;
    if (SUCCEEDED(dev->CreateBuffer(&bd, nullptr, &buf)) && buf) {
        D3D11_UNORDERED_ACCESS_VIEW_DESC ud{};
        ud.Format = DXGI_FORMAT_UNKNOWN;
        ud.ViewDimension = D3D11_UAV_DIMENSION_BUFFER;
        ud.Buffer.NumElements = 4096;
        dev->CreateUnorderedAccessView(buf, &ud, &uav);
    }

    D3D11_QUERY_DESC qDisjDesc{ D3D11_QUERY_TIMESTAMP_DISJOINT, 0 };
    D3D11_QUERY_DESC qTsDesc{ D3D11_QUERY_TIMESTAMP, 0 };
    ID3D11Query* qDisj = nullptr;
    ID3D11Query* qStart = nullptr;
    ID3D11Query* qEnd = nullptr;
    dev->CreateQuery(&qDisjDesc, &qDisj);
    dev->CreateQuery(&qTsDesc, &qStart);
    dev->CreateQuery(&qTsDesc, &qEnd);

    if (uav && qDisj && qStart && qEnd) {
        ctx->CSSetShader(cs, nullptr, 0);
        ctx->CSSetUnorderedAccessViews(0, 1, &uav, nullptr);

        // Warmup (lock GPU out of idle P8 into stable active P-state)
        for (int w = 0; w < 4; ++w) {
            ctx->Dispatch(64, 1, 1);
            ctx->Flush();
        }
        Sleep(2);

        const UINT groups[3] = { 16, 64, 192 };
        uint64_t medTicks[3]{};
        bool allValid = true;
        for (int g = 0; g < 3; ++g) {
            std::vector<uint64_t> trials;
            for (int t = 0; t < 5; ++t) {
                ctx->Begin(qDisj);
                ctx->End(qStart);
                ctx->Dispatch(groups[g], 1, 1);
                ctx->End(qEnd);
                ctx->End(qDisj);
                ctx->Flush();

                D3D11_QUERY_DATA_TIMESTAMP_DISJOINT disj{};
                UINT64 t0 = 0, t1 = 0;
                if (WaitQueryData(ctx, qDisj, &disj, sizeof(disj)) && !disj.Disjoint &&
                    disj.Frequency > 0 &&
                    WaitQueryData(ctx, qStart, &t0, sizeof(t0)) &&
                    WaitQueryData(ctx, qEnd, &t1, sizeof(t1)) && t1 >= t0) {
                    out.gpuClockFreqHz = disj.Frequency;
                    trials.push_back(t1 - t0);
                }
            }
            if (trials.empty()) {
                allValid = false;
            } else {
                std::nth_element(trials.begin(), trials.begin() + trials.size() / 2, trials.end());
                medTicks[g] = trials[trials.size() / 2];
            }
        }

        if (allValid && out.gpuClockFreqHz > 0) {
            out.gpuSkewMeasured = true;
            double base = (medTicks[0] > 0) ? static_cast<double>(medTicks[0]) : 1.0;
            std::ostringstream sk;
            sk << "FREQ=" << out.gpuClockFreqHz;
            // Quantize median SM/EU scaling slope cleanly to integer step (invariant across runs)
            for (int g = 1; g < 3; ++g) {
                int bucket = static_cast<int>(std::llround(static_cast<double>(medTicks[g]) / base));
                sk << "|R" << g << "=" << bucket;
            }
            std::string rawSk = sk.str();
            out.gpuEuSkewHash = Sha256HexStr(rawSk).substr(0, 16);

            // Multi-Pipeline VRAM / PCIe Copy-Engine Micro-Curve (1MB vs 4MB Staging->Default copy)
            D3D11_BUFFER_DESC stgDesc{};
            stgDesc.ByteWidth = 4u * 1024u * 1024u;
            stgDesc.Usage = D3D11_USAGE_STAGING;
            stgDesc.CPUAccessFlags = D3D11_CPU_ACCESS_WRITE;
            D3D11_BUFFER_DESC defDesc{};
            defDesc.ByteWidth = 4u * 1024u * 1024u;
            defDesc.Usage = D3D11_USAGE_DEFAULT;
            defDesc.BindFlags = D3D11_BIND_SHADER_RESOURCE;
            ID3D11Buffer* stgBuf = nullptr;
            ID3D11Buffer* defBuf = nullptr;
            if (SUCCEEDED(dev->CreateBuffer(&stgDesc, nullptr, &stgBuf)) &&
                SUCCEEDED(dev->CreateBuffer(&defDesc, nullptr, &defBuf)) && stgBuf && defBuf) {
                ctx->CopyResource(defBuf, stgBuf);
                ctx->Flush();
                uint64_t copy1Mb = 0, copy4Mb = 0;
                for (int pass = 0; pass < 2; ++pass) {
                    std::vector<uint64_t> cTrials;
                    D3D11_BOX box1{ 0, 0, 0, 1024u * 1024u, 1, 1 };
                    for (int t = 0; t < 5; ++t) {
                        ctx->Begin(qDisj);
                        ctx->End(qStart);
                        if (pass == 0) ctx->CopySubresourceRegion(defBuf, 0, 0, 0, 0, stgBuf, 0, &box1);
                        else           ctx->CopyResource(defBuf, stgBuf);
                        ctx->End(qEnd);
                        ctx->End(qDisj);
                        ctx->Flush();
                        D3D11_QUERY_DATA_TIMESTAMP_DISJOINT disj{};
                        UINT64 t0 = 0, t1 = 0;
                        if (WaitQueryData(ctx, qDisj, &disj, sizeof(disj)) && !disj.Disjoint &&
                            WaitQueryData(ctx, qStart, &t0, sizeof(t0)) &&
                            WaitQueryData(ctx, qEnd, &t1, sizeof(t1)) && t1 >= t0) {
                            cTrials.push_back(t1 - t0);
                        }
                    }
                    if (!cTrials.empty()) {
                        std::nth_element(cTrials.begin(), cTrials.begin() + cTrials.size() / 2, cTrials.end());
                        if (pass == 0) copy1Mb = cTrials[cTrials.size() / 2];
                        else           copy4Mb = cTrials[cTrials.size() / 2];
                    }
                }
                if (copy1Mb > 0 && copy4Mb > 0) {
                    // Wide integer step quantizer absorbs GPU thermals/driver P-state micro-variance pre-launch
                    int ratioQ = static_cast<int>(std::llround(static_cast<double>(copy4Mb) / static_cast<double>(copy1Mb)));
                    std::ostringstream mc;
                    mc << rawSk << "|C4=" << ratioQ;
                    out.gpuMultiCurveHash = Sha256HexStr(mc.str()).substr(0, 16);
                }

                // Cross-Domain Hardware Quartz PPM Drift (GPU Clock Oscillator vs Motherboard QPC over ~30ms)
                LARGE_INTEGER qf{}, q0{}, q1{};
                QueryPerformanceFrequency(&qf);
                ctx->Begin(qDisj);
                ctx->End(qStart);
                ctx->Flush();
                QueryPerformanceCounter(&q0);
                Sleep(30);
                ctx->End(qEnd);
                ctx->End(qDisj);
                ctx->Flush();
                QueryPerformanceCounter(&q1);
                D3D11_QUERY_DATA_TIMESTAMP_DISJOINT dPpm{};
                UINT64 gt0 = 0, gt1 = 0;
                if (qf.QuadPart > 0 && WaitQueryData(ctx, qDisj, &dPpm, sizeof(dPpm)) && !dPpm.Disjoint &&
                    dPpm.Frequency > 0 && WaitQueryData(ctx, qStart, &gt0, sizeof(gt0)) &&
                    WaitQueryData(ctx, qEnd, &gt1, sizeof(gt1)) && gt1 > gt0 && q1.QuadPart > q0.QuadPart) {
                    double qpcSec = static_cast<double>(q1.QuadPart - q0.QuadPart) / static_cast<double>(qf.QuadPart);
                    double gpuSec = static_cast<double>(gt1 - gt0) / static_cast<double>(dPpm.Frequency);
                    if (qpcSec > 0.005) {
                        out.gpuQpcPpmDrift = ((gpuSec - qpcSec) / qpcSec) * 1000000.0;
                    }
                }
            }
            if (defBuf) defBuf->Release();
            if (stgBuf) stgBuf->Release();
        }
    }

    if (qEnd) qEnd->Release();
    if (qStart) qStart->Release();
    if (qDisj) qDisj->Release();
    if (uav) uav->Release();
    if (buf) buf->Release();
    cs->Release();
    ctx->Release();
    dev->Release();
    FreeLibrary(hComp);
    FreeLibrary(hD3d11);
}

void VerifyTpmEkCertificate(const uint8_t* certDer, size_t certLen, AntiSpooferReport& out) {
    if (!certDer || certLen < 64) return;
    PCCERT_CONTEXT pCert = CertCreateCertificateContext(
        X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
        certDer,
        static_cast<DWORD>(certLen));
    if (!pCert) return;

    wchar_t issBuf[256]{};
    CertGetNameStringW(pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_NAME_ISSUER_FLAG, nullptr, issBuf, 256);
    wchar_t subBuf[256]{};
    CertGetNameStringW(pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, subBuf, 256);

    out.tpmEkCertIssuer = WideToUtf8Local(issBuf);
    out.tpmEkCertThumbprint = Sha256HexStr(std::string(reinterpret_cast<const char*>(certDer), certLen)).substr(0, 24);
    std::string subUtf8 = WideToUtf8Local(subBuf);
    std::string lowIss = ToLowerLocal(out.tpmEkCertIssuer);

    bool selfSigned = (!out.tpmEkCertIssuer.empty() && out.tpmEkCertIssuer == subUtf8);
    bool dummyKeyword = (lowIss.find("swtpm") != std::string::npos ||
                         lowIss.find("qemu") != std::string::npos ||
                         lowIss.find("virtual") != std::string::npos ||
                         lowIss.find("spoofer") != std::string::npos);
    bool trustedVendorCa = (lowIss.find("amd") != std::string::npos ||
                            lowIss.find("intel") != std::string::npos ||
                            lowIss.find("infineon") != std::string::npos ||
                            lowIss.find("nuvoton") != std::string::npos ||
                            lowIss.find("stmicro") != std::string::npos ||
                            lowIss.find("nationz") != std::string::npos ||
                            lowIss.find("microsoft") != std::string::npos ||
                            lowIss.find("pluton") != std::string::npos ||
                            lowIss.find("qualcomm") != std::string::npos ||
                            lowIss.find("tpm") != std::string::npos);

    CERT_CHAIN_PARA chainPara{};
    chainPara.cbSize = sizeof(chainPara);
    PCCERT_CHAIN_CONTEXT pChain = nullptr;
    BOOL chainBuilt = CertGetCertificateChain(
        nullptr, pCert, nullptr, nullptr, &chainPara,
        CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL, nullptr, &pChain);
    if (chainBuilt && pChain) {
        DWORD errStatus = pChain->TrustStatus.dwErrorStatus;
        // Hardware vendor EK intermediate CAs aren't always in Windows root store without Windows Update;
        // verify structural non-self-signed manufacturer cert & no explicit revocation/signature invalidation!
        bool sigBroken = (errStatus & (CERT_TRUST_IS_NOT_SIGNATURE_VALID | CERT_TRUST_IS_REVOKED)) != 0;
        out.tpmEkCertValid = (!selfSigned && !dummyKeyword && !sigBroken && !out.tpmEkCertIssuer.empty());
        out.tpmEkCertCaPinned = (out.tpmEkCertValid && trustedVendorCa);
        CertFreeCertificateChain(pChain);
    } else {
        out.tpmEkCertValid = (!selfSigned && !dummyKeyword && !out.tpmEkCertIssuer.empty());
        out.tpmEkCertCaPinned = (out.tpmEkCertValid && trustedVendorCa);
    }

    if (selfSigned || dummyKeyword) {
        out.tpmEmulationSuspected = true;
    }
    CertFreeCertificateContext(pCert);
}

void CollectGhostUsbHistory(AntiSpooferReport& out) {
    static const wchar_t* kRoots[2] = {
        L"SYSTEM\\CurrentControlSet\\Enum\\USB",
        L"SYSTEM\\CurrentControlSet\\Enum\\USBSTOR"
    };

    std::set<std::string> uniqueSerials;
    for (const wchar_t* rootPath : kRoots) {
        HKEY hRoot = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, rootPath, 0, KEY_READ, &hRoot) != ERROR_SUCCESS) continue;

        wchar_t devBuf[256]{};
        DWORD devIdx = 0;
        while (true) {
            DWORD devLen = 256;
            if (RegEnumKeyExW(hRoot, devIdx++, devBuf, &devLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            std::wstring devName(devBuf, devLen);
            std::string lowDev = ToLowerLocal(WideToUtf8Local(devName));
            if (lowDev.find("root_hub") != std::string::npos || lowDev.find("vid_") == std::string::npos && lowDev.find("disk&") == std::string::npos) {
                continue;
            }

            HKEY hDev = nullptr;
            if (RegOpenKeyExW(hRoot, devBuf, 0, KEY_READ, &hDev) != ERROR_SUCCESS) continue;
            wchar_t instBuf[256]{};
            DWORD instIdx = 0;
            while (true) {
                DWORD instLen = 256;
                if (RegEnumKeyExW(hDev, instIdx++, instBuf, &instLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
                std::string inst = WideToUtf8Local(std::wstring(instBuf, instLen));
                // Persistent hardware serials lack '&' (Windows synthesizes port-based IDs with '&' like 6&1a2b3c&0)
                if (inst.size() >= 6 && inst.find('&') == std::string::npos) {
                    uniqueSerials.insert(lowDev + "#" + ToLowerLocal(inst));
                }
            }
            RegCloseKey(hDev);
        }
        RegCloseKey(hRoot);
    }

    out.ghostUsbHistoryCount = static_cast<int>(uniqueSerials.size());
    if (!uniqueSerials.empty()) {
        std::string joined;
        for (const auto& s : uniqueSerials) joined += s + ";";
        out.ghostUsbHistoryHash = Sha256HexStr(joined).substr(0, 24);
    }
}

void InspectPebAndHeaderIntegrity(AntiSpooferReport& out) {
    // Compare EnumProcessModules count vs x64 PEB InMemoryOrderModuleList + verify MZ/PE headers intact
    HMODULE mods[512]{};
    DWORD cbNeeded = 0;
    if (!EnumProcessModules(GetCurrentProcess(), mods, sizeof(mods), &cbNeeded)) return;
    DWORD modCount = (std::min<DWORD>)(512, cbNeeded / sizeof(HMODULE));

    // Read PEB->Ldr->InMemoryOrderModuleList safely on x64
    std::set<uintptr_t> pebBases;
    const auto* peb = reinterpret_cast<const uint8_t*>(__readgsqword(0x60));
    if (peb) {
        const auto* ldr = *reinterpret_cast<const uint8_t* const*>(peb + 0x18);
        if (ldr) {
            const auto* head = reinterpret_cast<const LIST_ENTRY*>(ldr + 0x20);
            const LIST_ENTRY* cur = head->Flink;
            int guard = 0;
            while (cur && cur != head && guard++ < 512) {
                // InMemoryOrderLinks is at offset 0x10 inside LDR_DATA_TABLE_ENTRY; DllBase is at +0x30 (so cur - 0x10 + 0x30 = +0x20)
                uintptr_t dllBase = *reinterpret_cast<const uintptr_t*>(reinterpret_cast<const uint8_t*>(cur) + 0x20);
                if (dllBase) pebBases.insert(dllBase);
                cur = cur->Flink;
            }
        }
    }

    for (DWORD i = 0; i < modCount; ++i) {
        uintptr_t base = reinterpret_cast<uintptr_t>(mods[i]);
        if (!pebBases.empty() && pebBases.count(base) == 0) {
            out.pebUnlinkedModules++;
        }
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(mods[i], &mbi, sizeof(mbi)) == sizeof(mbi) &&
            mbi.State == MEM_COMMIT && (mbi.Protect & PAGE_NOACCESS) == 0 && (mbi.Protect & PAGE_GUARD) == 0) {
            const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
            if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
                out.erasedPeHeaders++;
            }
        }
    }
}

void MeasureDisplayDdcAndVBlank(AntiSpooferReport& out) {
    // 1. Physical Monitor DDC/CI I2C capabilities string (dxva2.dll)
    HMODULE hDxva2 = LoadLibraryW(L"dxva2.dll");
    if (hDxva2) {
        using PFN_GetNumPhys = BOOL(WINAPI*)(HMONITOR, LPDWORD);
        using PFN_GetPhys    = BOOL(WINAPI*)(HMONITOR, DWORD, LPPHYSICAL_MONITOR);
        using PFN_Destroy    = BOOL(WINAPI*)(DWORD, LPPHYSICAL_MONITOR);
        using PFN_GetCapLen  = BOOL(WINAPI*)(HANDLE, LPDWORD);
        using PFN_GetCapStr  = BOOL(WINAPI*)(HANDLE, LPSTR, DWORD);

        auto pGetNum = reinterpret_cast<PFN_GetNumPhys>(GetProcAddress(hDxva2, "GetNumberOfPhysicalMonitorsFromHMONITOR"));
        auto pGetMon = reinterpret_cast<PFN_GetPhys>(GetProcAddress(hDxva2, "GetPhysicalMonitorsFromHMONITOR"));
        auto pDestr  = reinterpret_cast<PFN_Destroy>(GetProcAddress(hDxva2, "DestroyPhysicalMonitors"));
        auto pCapLen = reinterpret_cast<PFN_GetCapLen>(GetProcAddress(hDxva2, "GetCapabilitiesStringLength"));
        auto pCapStr = reinterpret_cast<PFN_GetCapStr>(GetProcAddress(hDxva2, "CapabilitiesRequestAndCapabilitiesReply"));

        if (pGetNum && pGetMon && pDestr) {
            struct DdcCtx {
                PFN_GetNumPhys pGetNum;
                PFN_GetPhys    pGetMon;
                PFN_Destroy    pDestr;
                PFN_GetCapLen  pCapLen;
                PFN_GetCapStr  pCapStr;
                std::vector<std::string> sigs;
                int count = 0;
            } ctx{pGetNum, pGetMon, pDestr, pCapLen, pCapStr, {}, 0};

            auto enumProc = [](HMONITOR hMon, HDC, LPRECT, LPARAM lParam) -> BOOL {
                auto* c = reinterpret_cast<DdcCtx*>(lParam);
                DWORD cnt = 0;
                if (!c->pGetNum(hMon, &cnt) || cnt == 0 || cnt > 8) return TRUE;
                std::vector<PHYSICAL_MONITOR> pm(cnt);
                if (c->pGetMon(hMon, cnt, pm.data())) {
                    for (DWORD i = 0; i < cnt; ++i) {
                        c->count++;
                        std::string desc = WideToUtf8Local(pm[i].szPhysicalMonitorDescription);
                        std::string capStr;
                        if (c->pCapLen && c->pCapStr) {
                            DWORD cLen = 0;
                            if (c->pCapLen(pm[i].hPhysicalMonitor, &cLen) && cLen > 4 && cLen < 4096) {
                                std::string buf(cLen, '\0');
                                if (c->pCapStr(pm[i].hPhysicalMonitor, buf.data(), cLen)) {
                                    capStr = buf.c_str();
                                }
                            }
                        }
                        c->sigs.push_back(desc + "|" + capStr);
                    }
                    c->pDestr(cnt, pm.data());
                }
                return TRUE;
            };
            EnumDisplayMonitors(nullptr, nullptr, enumProc, reinterpret_cast<LPARAM>(&ctx));
            out.ddcMonitorCount = ctx.count;
            if (!ctx.sigs.empty()) {
                std::sort(ctx.sigs.begin(), ctx.sigs.end());
                std::string joined;
                for (const auto& s : ctx.sigs) joined += s + ";";
                out.ddcCapsHash = Sha256HexStr(joined).substr(0, 24);
            }
        }
        FreeLibrary(hDxva2);
    }

    // 2. DXGI IDXGIOutput::WaitForVBlank exact pixel-clock quartz period over 12 VBlanks (~80-200ms)
    HMODULE hDxgi = LoadLibraryW(L"dxgi.dll");
    if (hDxgi) {
        using PFN_CreateFactory = HRESULT(WINAPI*)(REFIID, void**);
        auto pCreateFac = reinterpret_cast<PFN_CreateFactory>(GetProcAddress(hDxgi, "CreateDXGIFactory1"));
        if (pCreateFac) {
            IDXGIFactory* fac = nullptr;
            if (SUCCEEDED(pCreateFac(__uuidof(IDXGIFactory), reinterpret_cast<void**>(&fac))) && fac) {
                IDXGIAdapter* adap = nullptr;
                if (fac->EnumAdapters(0, &adap) == S_OK && adap) {
                    IDXGIOutput* disp = nullptr;
                    if (adap->EnumOutputs(0, &disp) == S_OK && disp) {
                        LARGE_INTEGER freq{}, t0{}, t1{};
                        QueryPerformanceFrequency(&freq);
                        if (SUCCEEDED(disp->WaitForVBlank())) {
                            QueryPerformanceCounter(&t0);
                            int okFrames = 0;
                            for (int f = 0; f < 10; ++f) {
                                if (SUCCEEDED(disp->WaitForVBlank())) okFrames++;
                                else break;
                            }
                            QueryPerformanceCounter(&t1);
                            if (okFrames == 10 && freq.QuadPart > 0 && t1.QuadPart > t0.QuadPart) {
                                double secs = static_cast<double>(t1.QuadPart - t0.QuadPart) / static_cast<double>(freq.QuadPart);
                                double hz = 10.0 / secs;
                                if (hz >= 23.0 && hz <= 600.0) {
                                    out.vblankMeasuredHz = hz;
                                    // Quantize to 0.5 Hz bin (distinguishes 59.94 vs 60.0 vs 143.9 vs 165 vs 240 quartz)
                                    int qHz = static_cast<int>(std::llround(hz * 2.0));
                                    out.vblankQuartzSig = Sha256HexStr("VBLANK_QHZ=" + std::to_string(qHz)).substr(0, 16);
                                }
                            }
                        }
                        disp->Release();
                    }
                    adap->Release();
                }
                fac->Release();
            }
        }
        FreeLibrary(hDxgi);
    }
}

void CollectNvmeDeepGeometry(AntiSpooferReport& out) {
    // 1. Track max monotonic SMART hours/cycles + drive geometry across all detected drives
    std::ostringstream geom;
    for (const auto& d : out.drives) {
        if (d.smartReadable && d.powerOnHours > out.maxSmartHours)  out.maxSmartHours = d.powerOnHours;
        if (d.smartReadable && d.powerCycles > out.maxSmartCycles)  out.maxSmartCycles = d.powerCycles;
        geom << d.ioctlVendor << "|" << d.ioctlProduct << "|" << d.ioctlFwRevision << "|"
             << d.msftUniqueId << "|" << d.gptDiskGuid << ";";
    }

    // 2. Exact C:\ total capacity in bytes + read raw NVMe/Disk IEEE EUI-64 / GPT Layout if accessible
    ULARGE_INTEGER cTotal{};
    if (GetDiskFreeSpaceExW(L"C:\\", nullptr, &cTotal, nullptr)) {
        geom << "C_BYTES=" << cTotal.QuadPart << "|";
    }

    for (int idx = 0; idx < 4; ++idx) {
        std::wstring dpath = L"\\\\.\\PhysicalDrive" + std::to_wstring(idx);
        HANDLE hDisk = CreateFileW(dpath.c_str(), FILE_READ_ATTRIBUTES,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (hDisk == INVALID_HANDLE_VALUE) {
            hDisk = CreateFileW(dpath.c_str(), GENERIC_READ,
                                FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        }
        if (hDisk == INVALID_HANDLE_VALUE) continue;

        GET_LENGTH_INFORMATION lenInfo{};
        DWORD bytesRet = 0;
        if (DeviceIoControl(hDisk, IOCTL_DISK_GET_LENGTH_INFO, nullptr, 0,
                            &lenInfo, sizeof(lenInfo), &bytesRet, nullptr)) {
            geom << "D" << idx << "_LEN=" << lenInfo.Length.QuadPart << "|";
        }

        STORAGE_PROPERTY_QUERY q{};
        q.PropertyId = StorageDeviceIdProperty;
        q.QueryType  = PropertyStandardQuery;
        std::vector<uint8_t> idBuf(1024, 0);
        if (DeviceIoControl(hDisk, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q),
                            idBuf.data(), static_cast<DWORD>(idBuf.size()), &bytesRet, nullptr) &&
            bytesRet >= sizeof(STORAGE_DEVICE_ID_DESCRIPTOR)) {
            const auto* desc = reinterpret_cast<const STORAGE_DEVICE_ID_DESCRIPTOR*>(idBuf.data());
            geom << "D" << idx << "_IDCNT=" << desc->NumberOfIdentifiers << "_"
                 << Sha256HexStr(std::string(reinterpret_cast<const char*>(idBuf.data()), bytesRet)).substr(0, 12) << "|";
        }

        std::vector<uint8_t> layBuf(4096, 0);
        if (DeviceIoControl(hDisk, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, nullptr, 0,
                            layBuf.data(), static_cast<DWORD>(layBuf.size()), &bytesRet, nullptr) &&
            bytesRet >= sizeof(DRIVE_LAYOUT_INFORMATION_EX)) {
            const auto* lay = reinterpret_cast<const DRIVE_LAYOUT_INFORMATION_EX*>(layBuf.data());
            if (lay->PartitionStyle == PARTITION_STYLE_GPT) {
                wchar_t gStr[64]{};
                StringFromGUID2(lay->Gpt.DiskId, gStr, 64);
                geom << "D" << idx << "_GPT=" << WideToUtf8Local(gStr) << "|";
                for (DWORD p = 0; p < (std::min<DWORD>)(lay->PartitionCount, 12); ++p) {
                    const auto& pe = lay->PartitionEntry[p];
                    static const GUID kEfiSysGuid = { 0xc12a7328, 0xf81f, 0x11d2, { 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b } };
                    if (std::memcmp(&pe.Gpt.PartitionType, &kEfiSysGuid, sizeof(GUID)) == 0 && out.efiPartGuid.empty()) {
                        wchar_t eStr[64]{};
                        StringFromGUID2(pe.Gpt.PartitionId, eStr, 64);
                        out.efiPartGuid = WideToUtf8Local(eStr);
                        geom << "EFI=" << out.efiPartGuid << "|";
                    }
                }
            }
        }
        CloseHandle(hDisk);
    }

    std::string gStr = geom.str();
    if (!gStr.empty()) {
        out.nvmeGeomHash = Sha256HexStr(gStr).substr(0, 24);
    }
}

void MeasureCpuCacheAndBounceTopology(AntiSpooferReport& out) {
    unsigned int cores = std::thread::hardware_concurrency();
    out.cpuCoreCount = cores;
    if (cores < 2) return;

    auto measurePairNs = [](DWORD_PTR maskA, DWORD_PTR maskB) -> double {
        struct alignas(64) TurnPad { std::atomic<uint32_t> turn{0}; };
        TurnPad pad;
        std::atomic<bool> ready{false};
        constexpr uint32_t kRounds = 12000;

        std::thread peer([&]() {
            SetThreadAffinityMask(GetCurrentThread(), maskB);
            SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
            ready.store(true, std::memory_order_release);
            for (uint32_t i = 0; i < kRounds; ++i) {
                while (pad.turn.load(std::memory_order_acquire) != 1) { _mm_pause(); }
                pad.turn.store(0, std::memory_order_release);
            }
        });

        while (!ready.load(std::memory_order_acquire)) SwitchToThread();
        DWORD_PTR prevAff = SetThreadAffinityMask(GetCurrentThread(), maskA);
        int prevPrio = GetThreadPriority(GetCurrentThread());
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);

        LARGE_INTEGER freq{}, q0{}, q1{};
        QueryPerformanceFrequency(&freq);
        QueryPerformanceCounter(&q0);
        for (uint32_t i = 0; i < kRounds; ++i) {
            pad.turn.store(1, std::memory_order_release);
            while (pad.turn.load(std::memory_order_acquire) != 0) { _mm_pause(); }
        }
        QueryPerformanceCounter(&q1);

        SetThreadPriority(GetCurrentThread(), prevPrio);
        if (prevAff) SetThreadAffinityMask(GetCurrentThread(), prevAff);
        if (peer.joinable()) peer.join();

        if (freq.QuadPart <= 0) return 0.0;
        double ns = (static_cast<double>(q1.QuadPart - q0.QuadPart) * 1e9) /
                    (static_cast<double>(freq.QuadPart) * static_cast<double>(kRounds));
        return ns;
    };

    out.cpuSmtNs = measurePairNs(1ULL, 2ULL);
    DWORD_PTR farMask = (cores >= 8) ? (1ULL << ((cores - 1) & 63u)) : ((cores >= 4) ? 4ULL : 2ULL);
    out.cpuCrossCcdNs = measurePairNs(1ULL, farMask);

    // Coarse topological ratio distinguishes SMT siblings vs separate physical cores/CCDs
    double ratio = (out.cpuSmtNs > 1.0) ? (out.cpuCrossCcdNs / out.cpuSmtNs) : 1.0;
    int bucket = (ratio >= 1.55) ? 2 : 1; // 2 = asymmetric cross-CCD or strong SMT split, 1 = flat/uniform
    std::ostringstream oss;
    oss << "CORES=" << cores << "|ASYM=" << bucket;
    out.cpuTopologyHash = Sha256HexStr(oss.str()).substr(0, 16);
}

void CollectRoomRadioAndLanAnchors(AntiSpooferReport& out) {
    // 1. Paired Bluetooth Device MACs (HKLM\SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Devices)
    HKEY hBt = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SYSTEM\\CurrentControlSet\\Services\\BTHPORT\\Parameters\\Devices",
                      0, KEY_READ, &hBt) == ERROR_SUCCESS) {
        std::vector<std::string> btMacs;
        wchar_t sub[128]{};
        DWORD idx = 0;
        while (true) {
            DWORD len = 128;
            if (RegEnumKeyExW(hBt, idx++, sub, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            std::string s = ToLowerLocal(WideToUtf8Local(std::wstring(sub, len)));
            if (s.size() >= 12) btMacs.push_back(s);
        }
        RegCloseKey(hBt);
        std::sort(btMacs.begin(), btMacs.end());
        out.btPairedCount = static_cast<int>(btMacs.size());
        if (!btMacs.empty()) {
            std::string j;
            for (const auto& b : btMacs) j += b + ";";
            out.btDeviceHash = Sha256HexStr(j).substr(0, 24);
        }
    }

    // 2. Ambient Wi-Fi BSSID neighborhood via wlanapi.dll (no network probe, local passive cache)
    HMODULE hWlan = LoadLibraryW(L"wlanapi.dll");
    if (hWlan) {
        using PFN_WlanOpen  = DWORD(WINAPI*)(DWORD, PVOID, PDWORD, PHANDLE);
        using PFN_WlanClose = DWORD(WINAPI*)(HANDLE, PVOID);
        using PFN_WlanEnum  = DWORD(WINAPI*)(HANDLE, PVOID, PWLAN_INTERFACE_INFO_LIST*);
        using PFN_WlanBss   = DWORD(WINAPI*)(HANDLE, const GUID*, const PDOT11_SSID, DOT11_BSS_TYPE, BOOL, PVOID, PWLAN_BSS_LIST*);
        using PFN_WlanFree  = VOID(WINAPI*)(PVOID);

        auto pOpen  = reinterpret_cast<PFN_WlanOpen>(GetProcAddress(hWlan, "WlanOpenHandle"));
        auto pClose = reinterpret_cast<PFN_WlanClose>(GetProcAddress(hWlan, "WlanCloseHandle"));
        auto pEnum  = reinterpret_cast<PFN_WlanEnum>(GetProcAddress(hWlan, "WlanEnumInterfaces"));
        auto pBss   = reinterpret_cast<PFN_WlanBss>(GetProcAddress(hWlan, "WlanGetNetworkBssList"));
        auto pFree  = reinterpret_cast<PFN_WlanFree>(GetProcAddress(hWlan, "WlanFreeMemory"));

        HANDLE hCli = nullptr;
        DWORD neg = 0;
        if (pOpen && pClose && pEnum && pBss && pFree && pOpen(2, nullptr, &neg, &hCli) == ERROR_SUCCESS && hCli) {
            PWLAN_INTERFACE_INFO_LIST pIfs = nullptr;
            if (pEnum(hCli, nullptr, &pIfs) == ERROR_SUCCESS && pIfs) {
                std::vector<std::pair<LONG, std::string>> bssids;
                for (DWORD i = 0; i < pIfs->dwNumberOfItems; ++i) {
                    PWLAN_BSS_LIST pBssList = nullptr;
                    if (pBss(hCli, &pIfs->InterfaceInfo[i].InterfaceGuid, nullptr, dot11_BSS_type_infrastructure,
                             FALSE, nullptr, &pBssList) == ERROR_SUCCESS && pBssList) {
                        for (DWORD b = 0; b < pBssList->dwNumberOfItems; ++b) {
                            const auto& ent = pBssList->wlanBssEntries[b];
                            std::ostringstream mac;
                            mac << std::hex << std::setfill('0');
                            for (int m = 0; m < 6; ++m) {
                                if (m) mac << ":";
                                mac << std::setw(2) << static_cast<unsigned>(ent.dot11Bssid[m]);
                            }
                            bssids.push_back({ ent.lRssi, mac.str() });
                        }
                        pFree(pBssList);
                    }
                }
                pFree(pIfs);
                if (!bssids.empty()) {
                    // Pick top-3 strongest ambient BSSIDs in range & sort lexicographically
                    std::sort(bssids.begin(), bssids.end(), [](const auto& a, const auto& b) { return a.first > b.first; });
                    std::vector<std::string> top;
                    for (size_t k = 0; k < (std::min<size_t>)(3, bssids.size()); ++k) top.push_back(bssids[k].second);
                    std::sort(top.begin(), top.end());
                    std::string j;
                    for (const auto& s : top) j += s + ";";
                    out.wlanBssidAnchorHash = Sha256HexStr(j).substr(0, 24);
                }
            }
            pClose(hCli, nullptr);
        }
        FreeLibrary(hWlan);
    }

    // 3. SSDP M-SEARCH multicast discovery on local LAN (routers/NAS/SmartTVs, 140ms budget)
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
        SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (s != INVALID_SOCKET) {
            DWORD rcvTimeoutMs = 140;
            setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&rcvTimeoutMs), sizeof(rcvTimeoutMs));

            sockaddr_in dst{};
            dst.sin_family = AF_INET;
            dst.sin_port = htons(1900);
            inet_pton(AF_INET, "239.255.255.250", &dst.sin_addr);

            const char* msearch =
                "M-SEARCH * HTTP/1.1\r\n"
                "HOST: 239.255.255.250:1900\r\n"
                "MAN: \"ssdp:discover\"\r\n"
                "MX: 1\r\n"
                "ST: upnp:rootdevice\r\n\r\n";
            sendto(s, msearch, static_cast<int>(std::strlen(msearch)), 0,
                   reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));

            std::set<std::string> lanUsns;
            char rbuf[1024]{};
            for (int iter = 0; iter < 6; ++iter) {
                sockaddr_in from{};
                int flen = sizeof(from);
                int r = recvfrom(s, rbuf, sizeof(rbuf) - 1, 0, reinterpret_cast<sockaddr*>(&from), &flen);
                if (r <= 0) break;
                rbuf[r] = '\0';
                std::string resp(rbuf, r);
                auto uPos = ToLowerLocal(resp).find("usn:");
                if (uPos != std::string::npos) {
                    auto endL = resp.find_first_of("\r\n", uPos);
                    std::string usn = resp.substr(uPos + 4, (endL == std::string::npos) ? 64 : (endL - uPos - 4));
                    lanUsns.insert(usn);
                }
            }
            closesocket(s);
            out.lanSsdpCount = static_cast<int>(lanUsns.size());
            if (!lanUsns.empty()) {
                std::string j;
                for (const auto& u : lanUsns) j += u + "|";
                out.lanSsdpHash = Sha256HexStr(j).substr(0, 24);
            }
        }
        WSACleanup();
    }
}

} // namespace kry
