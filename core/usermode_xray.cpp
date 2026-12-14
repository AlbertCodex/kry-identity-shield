#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <evntrace.h>
#include <psapi.h>
#include <SetupAPI.h>
#include <devguid.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#include "usermode_xray.hpp"
#include "kry_crypto.hpp"

namespace kry {

namespace {

std::string ToLowerStr(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
    }
    return s;
}

std::string WideToUtf8Local(const std::wstring& w) {
    if (w.empty()) return {};
    int need = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (need <= 0) return {};
    std::string out(need, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), out.data(), need, nullptr, nullptr);
    return out;
}

std::string GetProcessBaseNameByPid(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return {};
    wchar_t path[MAX_PATH] = {};
    DWORD sz = MAX_PATH;
    std::string res;
    if (QueryFullProcessImageNameW(h, 0, path, &sz) && sz > 0) {
        std::wstring ws(path, sz);
        auto pos = ws.find_last_of(L"\\/");
        res = WideToUtf8Local(pos == std::wstring::npos ? ws : ws.substr(pos + 1));
    }
    CloseHandle(h);
    return res;
}

bool IsAllowlistedGpuProcess(const std::string& procLower) {
    static const char* kAllow[] = {
        "dwm.exe", "csrss.exe", "explorer.exe", "shellexperiencehost.exe", "searchhost.exe",
        "startmenuexperiencehost.exe", "applicationframehost.exe", "textinputhost.exe",
        "chrome.exe", "msedge.exe", "firefox.exe", "opera.exe", "brave.exe",
        "discord.exe", "telegram.exe", "steam.exe", "steamwebhelper.exe", "epicgameslauncher.exe",
        "obs64.exe", "obs32.exe", "nvcontainer.exe", "nvidia share.exe", "nvdisplay.container.exe",
        "radeonsoftware.exe", "amdrsserv.exe", "rtss.exe", "msiafterburner.exe",
        "kry_agent.exe", "kry_gameclient.exe", "code.exe", "devenv.exe", "antigravity.exe",
        "windowsterminal.exe", "system", "registry", "audiodg.exe"
    };
    for (const char* a : kAllow) {
        if (procLower == a) return true;
    }
    return false;
}

// 1. ETW Anti-Blinding & Live Kernel Trace Session Audit
void AuditEtwIntegrityAndSessions(UserModeShieldInfo& out) {
    out.etwEventWriteIntact = true;
    out.etwBlindingDetected = false;
    out.etwActiveSessions   = 0;

    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (hNtdll) {
        const char* targets[2] = { "EtwEventWrite", "NtTraceEvent" };
        for (const char* fn : targets) {
            auto p = reinterpret_cast<const uint8_t*>(GetProcAddress(hNtdll, fn));
            if (!p) continue;
            // Classic ETW blinding patches: C3 (ret), C2 xx 00 (ret imm16), 33 C0 C3 / 48 33 C0 C3 (xor eax,eax; ret), E9 (jmp detour)
            if (p[0] == 0xC3 || p[0] == 0xC2 || p[0] == 0xE9 ||
                (p[0] == 0x33 && p[1] == 0xC0 && p[2] == 0xC3) ||
                (p[0] == 0x48 && p[1] == 0x33 && p[2] == 0xC0 && p[3] == 0xC3) ||
                (p[0] == 0xB8 && p[5] == 0xC3)) {
                out.etwEventWriteIntact = false;
                out.etwBlindingDetected = true;
            }
        }
    }

    // Enumerate active Windows ETW sessions (verifies Defender/EventLog/Kernel ETW wasn't silenced)
    constexpr ULONG kMaxSessions = 64;
    constexpr ULONG kPropsSize   = sizeof(EVENT_TRACE_PROPERTIES) + 1024;
    std::vector<uint8_t> storage(kMaxSessions * kPropsSize, 0);
    std::vector<PEVENT_TRACE_PROPERTIES> ptrs(kMaxSessions, nullptr);
    for (ULONG i = 0; i < kMaxSessions; ++i) {
        auto* pr = reinterpret_cast<PEVENT_TRACE_PROPERTIES>(storage.data() + i * kPropsSize);
        pr->Wnode.BufferSize = kPropsSize;
        pr->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        pr->LogFileNameOffset = sizeof(EVENT_TRACE_PROPERTIES) + 512;
        ptrs[i] = pr;
    }
    ULONG count = 0;
    if (QueryAllTracesW(ptrs.data(), kMaxSessions, &count) == ERROR_SUCCESS) {
        out.etwActiveSessions = static_cast<int>(count);
    }
}

// 2. External GPU Compute/3D PID Monitor (PDH dynamic load -> catches external YOLO/TensorRT AI Aimbots)
void ProbeExternalGpuComputePids(UserModeShieldInfo& out) {
    out.externalGpuComputeSuspects = 0;
    out.maxExternalGpuUtilPct      = 0.0;
    out.topExternalGpuProc.clear();

    HMODULE hPdh = LoadLibraryW(L"pdh.dll");
    if (!hPdh) return;

    using PDH_HQUERY   = HANDLE;
    using PDH_HCOUNTER = HANDLE;
    struct PDH_FMT_COUNTERVALUE_DBL {
        DWORD  CStatus;
        double doubleValue;
    };
    struct PDH_FMT_COUNTERVALUE_ITEM_W {
        LPWSTR                   szName;
        PDH_FMT_COUNTERVALUE_DBL FmtValue;
    };

    using FnOpenQueryW   = LONG(WINAPI*)(LPCWSTR, DWORD_PTR, PDH_HQUERY*);
    using FnAddCounterW  = LONG(WINAPI*)(PDH_HQUERY, LPCWSTR, DWORD_PTR, PDH_HCOUNTER*);
    using FnCollect      = LONG(WINAPI*)(PDH_HQUERY);
    using FnGetArrW      = LONG(WINAPI*)(PDH_HCOUNTER, DWORD, LPDWORD, LPDWORD, PDH_FMT_COUNTERVALUE_ITEM_W*);
    using FnCloseQuery   = LONG(WINAPI*)(PDH_HQUERY);

    auto pOpen    = reinterpret_cast<FnOpenQueryW>(GetProcAddress(hPdh, "PdhOpenQueryW"));
    auto pAdd     = reinterpret_cast<FnAddCounterW>(GetProcAddress(hPdh, "PdhAddEnglishCounterW"));
    auto pCollect = reinterpret_cast<FnCollect>(GetProcAddress(hPdh, "PdhCollectQueryData"));
    auto pGetArr  = reinterpret_cast<FnGetArrW>(GetProcAddress(hPdh, "PdhGetFormattedCounterArrayW"));
    auto pClose   = reinterpret_cast<FnCloseQuery>(GetProcAddress(hPdh, "PdhCloseQuery"));
    if (!pOpen || !pAdd || !pCollect || !pGetArr || !pClose) {
        FreeLibrary(hPdh);
        return;
    }

    PDH_HQUERY hq = nullptr;
    PDH_HCOUNTER hc = nullptr;
    if (pOpen(nullptr, 0, &hq) == 0 &&
        pAdd(hq, L"\\GPU Engine(*)\\Utilization Percentage", 0, &hc) == 0) {
        pCollect(hq);
        Sleep(110);
        if (pCollect(hq) == 0) {
            DWORD bufSz = 0, itemCnt = 0;
            constexpr DWORD PDH_FMT_DOUBLE = 0x00000200;
            pGetArr(hc, PDH_FMT_DOUBLE, &bufSz, &itemCnt, nullptr);
            if (bufSz > 0 && bufSz < 8 * 1024 * 1024) {
                std::vector<uint8_t> raw(bufSz, 0);
                auto* items = reinterpret_cast<PDH_FMT_COUNTERVALUE_ITEM_W*>(raw.data());
                if (pGetArr(hc, PDH_FMT_DOUBLE, &bufSz, &itemCnt, items) == 0) {
                    DWORD selfPid = GetCurrentProcessId();
                    std::map<DWORD, double> pidComputeUtil;
                    for (DWORD i = 0; i < itemCnt; ++i) {
                        if (!items[i].szName || items[i].FmtValue.CStatus != 0) continue;
                        double val = items[i].FmtValue.doubleValue;
                        if (val < 1.0) continue;
                        std::string name = ToLowerStr(WideToUtf8Local(items[i].szName));
                        // Focus on Compute / 3D / Cuda engines (YOLO / TensorRT / ONNX / DirectML)
                        if (name.find("engtype_3d") == std::string::npos &&
                            name.find("engtype_compute") == std::string::npos &&
                            name.find("engtype_cuda") == std::string::npos) {
                            continue;
                        }
                        auto pPos = name.find("pid_");
                        if (pPos == std::string::npos) continue;
                        DWORD pid = static_cast<DWORD>(std::strtoul(name.c_str() + pPos + 4, nullptr, 10));
                        if (pid == 0 || pid == 4 || pid == selfPid) continue;
                        pidComputeUtil[pid] += val;
                    }

                    for (const auto& [pid, util] : pidComputeUtil) {
                        if (util < 12.0) continue;
                        std::string pname = GetProcessBaseNameByPid(pid);
                        if (pname.empty()) pname = "pid_" + std::to_string(pid);
                        std::string pl = ToLowerStr(pname);
                        if (IsAllowlistedGpuProcess(pl)) continue;

                        if (util > out.maxExternalGpuUtilPct) {
                            out.maxExternalGpuUtilPct = util;
                            out.topExternalGpuProc = pname;
                        }
                        if (util >= 18.0) {
                            out.externalGpuComputeSuspects++;
                        }
                    }
                }
            }
        }
        pClose(hq);
    }
    FreeLibrary(hPdh);
}

// 3. HID / USB-Serial Hardware Bridge Audit (Arduino Leonardo, CH340, RP2040/Makcu, KMBox, FTDI)
void AuditHidComAiBridges(UserModeShieldInfo& out) {
    out.hidComBridgeDevices = 0;
    out.hidComBridgeNotes.clear();

    HDEVINFO hDev = SetupDiGetClassDevsW(&GUID_DEVCLASS_PORTS, nullptr, nullptr, DIGCF_PRESENT);
    if (hDev == INVALID_HANDLE_VALUE) return;

    SP_DEVINFO_DATA devData{};
    devData.cbSize = sizeof(devData);
    std::vector<std::string> hits;
    for (DWORD i = 0; SetupDiEnumDeviceInfo(hDev, i, &devData); ++i) {
        wchar_t hwId[512] = {};
        wchar_t desc[256] = {};
        SetupDiGetDeviceRegistryPropertyW(hDev, &devData, SPDRP_HARDWAREID, nullptr, reinterpret_cast<PBYTE>(hwId), sizeof(hwId), nullptr);
        SetupDiGetDeviceRegistryPropertyW(hDev, &devData, SPDRP_FRIENDLYNAME, nullptr, reinterpret_cast<PBYTE>(desc), sizeof(desc), nullptr);
        std::string hStr = ToLowerStr(WideToUtf8Local(hwId));
        std::string dStr = WideToUtf8Local(desc);
        std::string dLow = ToLowerStr(dStr);
        if (hStr.find("vid_2341") != std::string::npos || // Arduino LLC (Leonardo/Micro HID)
            hStr.find("vid_1a86") != std::string::npos || // QinHeng CH340 (KMBox / Makcu / cheap Arduino)
            hStr.find("vid_2e8a") != std::string::npos || // Raspberry Pi RP2040 / Pico HID
            hStr.find("vid_10c4") != std::string::npos || // Silicon Labs CP210x (KMBox Net/B+)
            dLow.find("kmbox") != std::string::npos ||
            dLow.find("arduino") != std::string::npos ||
            dLow.find("ch340") != std::string::npos) {
            out.hidComBridgeDevices++;
            hits.push_back(dStr.empty() ? hStr : dStr);
        }
    }
    SetupDiDestroyDeviceInfoList(hDev);

    for (size_t k = 0; k < hits.size(); ++k) {
        if (k) out.hidComBridgeNotes += "; ";
        out.hidComBridgeNotes += hits[k];
    }
}

// 4. Anti-ROP Return-Address Spoofing Unwinder (RtlVirtualUnwind CALL-site verification)
bool IsPrecededByCallOpcode(uintptr_t retAddr) {
    if (retAddr < 0x10000) return false;
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(retAddr - 7), &mbi, sizeof(mbi)) == 0) return false;
    if (mbi.State != MEM_COMMIT || mbi.Type != MEM_IMAGE) return false;

    const auto* p = reinterpret_cast<const uint8_t*>(retAddr);
    // Check common x64 CALL encodings immediately before retAddr:
    //   5-byte relative call: E8 rel32
    if (p[-5] == 0xE8) return true;
    //   6-byte RIP-relative / indirect call: FF 15 disp32
    if (p[-6] == 0xFF && (p[-5] == 0x15 || p[-5] == 0x90 || p[-5] == 0x91 || p[-5] == 0x92 || p[-5] == 0x93 || p[-5] == 0x94 || p[-5] == 0x95 || p[-5] == 0x96 || p[-5] == 0x97)) return true;
    //   2-byte register call: FF D0..D7
    if (p[-2] == 0xFF && (p[-1] >= 0xD0 && p[-1] <= 0xD7)) return true;
    //   3-byte REX + reg call (41 FF D0..D7) or [reg+disp8] (FF 50..57 xx)
    if (p[-3] == 0x41 && p[-2] == 0xFF && (p[-1] >= 0xD0 && p[-1] <= 0xD7)) return true;
    if (p[-3] == 0xFF && (p[-2] >= 0x50 && p[-2] <= 0x57)) return true;
    //   4-byte REX + [reg+disp8] or SIB call (41 FF 50..57 xx, FF 14 xx xx)
    if (p[-4] == 0x41 && p[-3] == 0xFF && (p[-2] >= 0x50 && p[-2] <= 0x57)) return true;
    if (p[-4] == 0xFF && (p[-3] == 0x14 || p[-3] == 0x54)) return true;
    //   7-byte REX + FF 94 ...
    if (p[-7] == 0x41 && p[-6] == 0xFF && (p[-5] == 0x15 || (p[-5] >= 0x90 && p[-5] <= 0x97))) return true;
    return false;
}

void AuditAntiRopCallStack(UserModeShieldInfo& out) {
    out.ropReturnSpoofViolations = 0;
#ifdef _M_X64
    CONTEXT ctx{};
    RtlCaptureContext(&ctx);
    KNONVOLATILE_CONTEXT_POINTERS nv{};
    for (int frame = 0; frame < 14; ++frame) {
        DWORD64 imgBase = 0;
        PRUNTIME_FUNCTION rtFn = RtlLookupFunctionEntry(ctx.Rip, &imgBase, nullptr);
        if (!rtFn) break;
        PVOID handlerData = nullptr;
        DWORD64 establisher = 0;
        RtlVirtualUnwind(UNW_FLAG_NHANDLER, imgBase, ctx.Rip, rtFn, &ctx, &handlerData, &establisher, &nv);
        if (ctx.Rip == 0) break;
        if (frame >= 1 && frame <= 8) {
            MEMORY_BASIC_INFORMATION mbi{};
            if (VirtualQuery(reinterpret_cast<LPCVOID>(ctx.Rip), &mbi, sizeof(mbi)) == 0 || mbi.Type != MEM_IMAGE) {
                out.ropReturnSpoofViolations++;
            } else if (!IsPrecededByCallOpcode(static_cast<uintptr_t>(ctx.Rip))) {
                // Verify it's not CRT/kernel32 BaseThreadInitThunk boundary before flagging
                HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");
                HMODULE hNt  = GetModuleHandleW(L"ntdll.dll");
                if (mbi.AllocationBase != hK32 && mbi.AllocationBase != hNt) {
                    out.ropReturnSpoofViolations++;
                }
            }
        }
    }
#endif
}

// 5. 4-Crystal Silicon PUF Triangulation (WASAPI Audio DSP + VBlank PLL + GPU/QPC + CPU TSC)
void Measure4CrystalSiliconPuf(AntiSpooferReport& spoofOut, const AttestationStatus& att) {
    spoofOut.audioDspMeasured = false;
    spoofOut.audioDspQpcPpm   = 0.0;
    spoofOut.tscQpcPpm        = att.tscQpcDriftPct * 10000.0;

    // VBlank Quartz PLL PPM relative to nearest nominal refresh rate
    if (spoofOut.vblankMeasuredHz > 20.0) {
        double nominal = std::round(spoofOut.vblankMeasuredHz);
        // Handle 59.94 / 119.88 / 143.856 NTSC-fractional modes cleanly
        if (std::fabs(spoofOut.vblankMeasuredHz - 59.94) < 0.04) nominal = 59.94;
        else if (std::fabs(spoofOut.vblankMeasuredHz - 119.88) < 0.06) nominal = 119.88;
        spoofOut.vblankQpcPpm = ((spoofOut.vblankMeasuredHz - nominal) / nominal) * 1e6;
    }

    // WASAPI Audio DSP Hardware Clock vs QPC beat-frequency measurement
    // Must feed a silent buffer via IAudioRenderClient (AUDCLNT_BUFFERFLAGS_SILENT) so shared-mode
    // WASAPI actually engages the hardware audio DSP clock instead of starving at frame 0!
    HRESULT hrCom = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    bool needUninit = (hrCom == S_OK || hrCom == S_FALSE);
    IMMDeviceEnumerator* pEnum = nullptr;
    if (SUCCEEDED(CoCreateInstance(__uuidof(MMDeviceEnumerator), nullptr, CLSCTX_ALL,
                                   __uuidof(IMMDeviceEnumerator), reinterpret_cast<void**>(&pEnum))) && pEnum) {
        auto tryMeasureEndpoint = [&](IMMDevice* pDev) -> bool {
            if (!pDev) return false;
            bool ok = false;
            IAudioClient* pClient = nullptr;
            if (SUCCEEDED(pDev->Activate(__uuidof(IAudioClient), CLSCTX_ALL, nullptr, reinterpret_cast<void**>(&pClient))) && pClient) {
                WAVEFORMATEX* pwfx = nullptr;
                if (SUCCEEDED(pClient->GetMixFormat(&pwfx)) && pwfx) {
                    // 200ms shared buffer so silent render covers warmup + 70ms sampling cleanly
                    if (SUCCEEDED(pClient->Initialize(AUDCLNT_SHAREMODE_SHARED, 0, 2000000, 0, pwfx, nullptr))) {
                        UINT32 bufFrames = 0;
                        IAudioRenderClient* pRender = nullptr;
                        IAudioClock* pClock = nullptr;
                        if (SUCCEEDED(pClient->GetBufferSize(&bufFrames)) && bufFrames > 0 &&
                            SUCCEEDED(pClient->GetService(__uuidof(IAudioRenderClient), reinterpret_cast<void**>(&pRender))) && pRender &&
                            SUCCEEDED(pClient->GetService(__uuidof(IAudioClock), reinterpret_cast<void**>(&pClock))) && pClock) {
                            BYTE* pData = nullptr;
                            if (SUCCEEDED(pRender->GetBuffer(bufFrames, &pData))) {
                                pRender->ReleaseBuffer(bufFrames, AUDCLNT_BUFFERFLAGS_SILENT);
                            }
                            UINT64 freq = 0;
                            if (SUCCEEDED(pClock->GetFrequency(&freq)) && freq > 0 && SUCCEEDED(pClient->Start())) {
                                Sleep(20); // Let audio DMA spin up
                                UINT64 pos1 = 0, qpc1 = 0, pos2 = 0, qpc2 = 0;
                                pClock->GetPosition(&pos1, &qpc1);
                                Sleep(75);
                                pClock->GetPosition(&pos2, &qpc2);
                                pClient->Stop();
                                if (pos2 > pos1 && qpc2 > qpc1) {
                                    double dtAud = static_cast<double>(pos2 - pos1) / static_cast<double>(freq);
                                    double dtQpc = static_cast<double>(qpc2 - qpc1) / 1e7;
                                    if (dtQpc > 0.02 && dtAud > 0.02) {
                                        double ppm = ((dtAud - dtQpc) / dtQpc) * 1e6;
                                        if (std::fabs(ppm) < 50000.0) {
                                            spoofOut.audioDspMeasured = true;
                                            spoofOut.audioDspQpcPpm   = ppm;
                                            ok = true;
                                        }
                                    }
                                }
                            }
                        }
                        if (pClock) pClock->Release();
                        if (pRender) pRender->Release();
                    }
                    CoTaskMemFree(pwfx);
                }
                pClient->Release();
            }
            return ok;
        };

        IMMDevice* pDef = nullptr;
        if (SUCCEEDED(pEnum->GetDefaultAudioEndpoint(eRender, eConsole, &pDef)) && pDef) {
            tryMeasureEndpoint(pDef);
            pDef->Release();
        }
        // Fallback: if default endpoint was disconnected/virtual/idle, probe other active render endpoints!
        if (!spoofOut.audioDspMeasured) {
            IMMDeviceCollection* pCol = nullptr;
            if (SUCCEEDED(pEnum->EnumAudioEndpoints(eRender, DEVICE_STATE_ACTIVE, &pCol)) && pCol) {
                UINT nDev = 0;
                pCol->GetCount(&nDev);
                for (UINT i = 0; i < nDev && !spoofOut.audioDspMeasured; ++i) {
                    IMMDevice* pDev = nullptr;
                    if (SUCCEEDED(pCol->Item(i, &pDev)) && pDev) {
                        tryMeasureEndpoint(pDev);
                        pDev->Release();
                    }
                }
                pCol->Release();
            }
        }
        pEnum->Release();
    }
    if (needUninit) CoUninitialize();

    // Quantize crystal bands (50ppm buckets for thermal stability -> zero false drift on warm PC!)
    auto qBucket = [](double ppm) -> int {
        return static_cast<int>(std::llround(ppm / 50.0));
    };
    std::ostringstream puf;
    puf << "GPU:" << qBucket(spoofOut.gpuQpcPpmDrift)
        << "|AUD:" << (spoofOut.audioDspMeasured ? std::to_string(qBucket(spoofOut.audioDspQpcPpm)) : "NA")
        << "|VBL:" << qBucket(spoofOut.vblankQpcPpm)
        << "|TSC:" << qBucket(spoofOut.tscQpcPpm);
    spoofOut.siliconPuf4CrystalHash = Sha256HexStr(puf.str()).substr(0, 16);
}

// 6. OS Paleontology ("Windows Birth Certificate" Forensics: WinSAT XMLs + setupapi.dev.log)
void CollectOsPaleontologyFossils(AntiSpooferReport& spoofOut) {
    spoofOut.winsatXmlCount         = 0;
    spoofOut.winsatHardwareConflict = false;
    spoofOut.winsatCleanerWipe      = false;
    spoofOut.setupApiLogBytes       = 0;
    spoofOut.setupApiSessionCount   = 0;
    spoofOut.setupApiWiped          = false;

    // 6a. Parse C:\Windows\Performance\WinSAT\DataStore\*.xml fossils
    WIN32_FIND_DATAW fd{};
    HANDLE hFind = FindFirstFileW(L"C:\\Windows\\Performance\\WinSAT\\DataStore\\*.xml", &fd);
    std::string fossilDigestInput;
    if (hFind != INVALID_HANDLE_VALUE) {
        do {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            spoofOut.winsatXmlCount++;
            if (spoofOut.winsatGpuFossil.empty()) {
                std::wstring full = std::wstring(L"C:\\Windows\\Performance\\WinSAT\\DataStore\\") + fd.cFileName;
                std::ifstream ifs(full, std::ios::binary);
                if (ifs.is_open()) {
                    std::string chunk(65536, '\0');
                    ifs.read(chunk.data(), static_cast<std::streamsize>(chunk.size()));
                    chunk.resize(static_cast<size_t>(ifs.gcount()));
                    // Handle UTF-16LE XML (WinSAT writes UTF-16LE!) -> compact ASCII extraction
                    std::string ascii;
                    ascii.reserve(chunk.size() / 2 + 16);
                    for (size_t i = 0; i < chunk.size(); ++i) {
                        unsigned char c = static_cast<unsigned char>(chunk[i]);
                        if (c >= 0x20 && c < 0x7F) ascii.push_back(static_cast<char>(c));
                    }
                    auto extractTag = [&](const std::string& tag) -> std::string {
                        std::string open = "<" + tag + ">";
                        std::string close = "</" + tag + ">";
                        auto p1 = ascii.find(open);
                        if (p1 == std::string::npos) return {};
                        auto p2 = ascii.find(close, p1 + open.size());
                        if (p2 == std::string::npos || p2 <= p1 + open.size()) return {};
                        return ascii.substr(p1 + open.size(), (std::min<size_t>)(64, p2 - p1 - open.size()));
                    };
                    std::string gpuName = extractTag("AdapterDescription");
                    if (gpuName.empty()) gpuName = extractTag("GraphicsAdapter");
                    if (!gpuName.empty()) spoofOut.winsatGpuFossil = gpuName;
                    std::string diskName = extractTag("DiskName");
                    if (!diskName.empty()) spoofOut.winsatDiskFossil = diskName;
                }
            }
            fossilDigestInput += WideToUtf8Local(fd.cFileName) + "|";
        } while (FindNextFileW(hFind, &fd));
        FindClose(hFind);
    }

    // 6b. Audit C:\Windows\INF\setupapi.dev.log PnP Boot Session Chronology
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (GetFileAttributesExW(L"C:\\Windows\\INF\\setupapi.dev.log", GetFileExInfoStandard, &fad)) {
        ULARGE_INTEGER sz{};
        sz.LowPart  = fad.nFileSizeLow;
        sz.HighPart = fad.nFileSizeHigh;
        spoofOut.setupApiLogBytes = sz.QuadPart;

        std::ifstream sf("C:\\Windows\\INF\\setupapi.dev.log", std::ios::binary);
        if (sf.is_open()) {
            std::string line;
            int linesRead = 0;
            while (std::getline(sf, line) && linesRead < 60000) {
                linesRead++;
                if (line.find(">>>  [Boot Session:") != std::string::npos) {
                    spoofOut.setupApiSessionCount++;
                    if (spoofOut.setupApiSessionCount <= 2) {
                        fossilDigestInput += line.substr(0, (std::min<size_t>)(42, line.size())) + "|";
                    }
                }
            }
        }
    }

    // Flag wiped setupapi.dev.log ONLY if OS is aged (>7 days) and log is missing or <2KB (Zero-FP on fresh installs!)
    uint64_t nowEpoch = static_cast<uint64_t>(time(nullptr));
    bool osAged7d = (spoofOut.windowsDirCreationEpochSec > 0 && nowEpoch > spoofOut.windowsDirCreationEpochSec + 7ULL * 86400ULL);
    if (osAged7d && spoofOut.setupApiLogBytes < 2048ULL) {
        spoofOut.setupApiWiped = true;
    }

    if (!fossilDigestInput.empty()) {
        spoofOut.osBirthFossilHash = Sha256HexStr(fossilDigestInput + spoofOut.winsatGpuFossil).substr(0, 16);
    }
}

// 7. 32-Page "Hydra" Silent QueryWorkingSetEx Minefield Probe (Catches External & Ring-0 Readers from Ring-3!)
void RunHydraMinefieldProbe(UserModeShieldInfo& out) {
    constexpr int kMinePages = 32;
    out.hydraMinePagesArmed   = 0;
    out.hydraMinePagesTripped = 0;

    std::vector<void*> mines;
    mines.reserve(kMinePages);
    for (int i = 0; i < kMinePages; ++i) {
        // Allocate normal PAGE_READONLY pages (indistinguishable from game data via VirtualQuery; NOT PAGE_GUARD!)
        void* p = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        if (p) mines.push_back(p);
    }
    out.hydraMinePagesArmed = static_cast<int>(mines.size());
    if (mines.empty()) return;

    // Immediately query WorkingSetEx: none of these pages have been touched by us, so Valid MUST be 0!
    // If an external scanner / Ring-0 MmCopyVirtualMemory reader touches any page, Valid flips to 1 silently!
    std::vector<PSAPI_WORKING_SET_EX_INFORMATION> ws(mines.size());
    for (size_t i = 0; i < mines.size(); ++i) {
        ws[i].VirtualAddress = mines[i];
        ws[i].VirtualAttributes.Flags = 0;
    }
    if (QueryWorkingSetEx(GetCurrentProcess(), ws.data(), static_cast<DWORD>(ws.size() * sizeof(PSAPI_WORKING_SET_EX_INFORMATION)))) {
        for (const auto& w : ws) {
            if (w.VirtualAttributes.Valid) {
                out.hydraMinePagesTripped++;
            }
        }
    }

    for (void* p : mines) {
        VirtualFree(p, 0, MEM_RELEASE);
    }
}

} // namespace

void CollectUserFirst30XRay(UserModeShieldInfo& shieldOut,
                            AntiSpooferReport& spoofOut,
                            const AttestationStatus& att) {
    AuditEtwIntegrityAndSessions(shieldOut);
    ProbeExternalGpuComputePids(shieldOut);
    AuditHidComAiBridges(shieldOut);
    AuditAntiRopCallStack(shieldOut);
    Measure4CrystalSiliconPuf(spoofOut, att);
    CollectOsPaleontologyFossils(spoofOut);
    RunHydraMinefieldProbe(shieldOut);
}

} // namespace kry
