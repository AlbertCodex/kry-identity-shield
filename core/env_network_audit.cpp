#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <Windows.h>
#include "env_sensor.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <ctime>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

namespace kry {

namespace {

std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int sz = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (sz <= 0) return {};
    std::string out(sz, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), out.data(), sz, nullptr, nullptr);
    return out;
}

std::string ToLowerAscii(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

struct MouseSampleState {
    int rawEvents = 0;
    int injectedEvents = 0;
    std::vector<double> dtMs;
    std::vector<double> stepAngles;
    LARGE_INTEGER prevQpc{};
    LARGE_INTEGER qpcFreq{};
    bool hasPrev = false;
};

MouseSampleState* g_mouseState = nullptr;

LRESULT CALLBACK LowLevelMouseProc(int nCode, WPARAM wParam, LPARAM lParam) {
    if (nCode >= 0 && g_mouseState && lParam) {
        const auto* info = reinterpret_cast<const MSLLHOOKSTRUCT*>(lParam);
        if ((info->flags & LLMHF_INJECTED) || (info->flags & LLMHF_LOWER_IL_INJECTED)) {
            g_mouseState->injectedEvents++;
        }
    }
    return CallNextHookEx(nullptr, nCode, wParam, lParam);
}

LRESULT CALLBACK RawInputWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (msg == WM_INPUT && g_mouseState) {
        UINT dwSize = 0;
        GetRawInputData(reinterpret_cast<HRAWINPUT>(lParam), RID_INPUT, nullptr, &dwSize, sizeof(RAWINPUTHEADER));
        if (dwSize > 0 && dwSize <= 512) {
            BYTE buf[512]{};
            if (GetRawInputData(reinterpret_cast<HRAWINPUT>(lParam), RID_INPUT, buf, &dwSize, sizeof(RAWINPUTHEADER)) == dwSize) {
                const auto* raw = reinterpret_cast<const RAWINPUT*>(buf);
                if (raw->header.dwType == RIM_TYPEMOUSE) {
                    const LONG dx = raw->data.mouse.lLastX;
                    const LONG dy = raw->data.mouse.lLastY;
                    if (dx != 0 || dy != 0) {
                        g_mouseState->rawEvents++;
                        LARGE_INTEGER now{};
                        QueryPerformanceCounter(&now);
                        if (g_mouseState->hasPrev && g_mouseState->qpcFreq.QuadPart > 0) {
                            double ms = static_cast<double>(now.QuadPart - g_mouseState->prevQpc.QuadPart) * 1000.0 /
                                        static_cast<double>(g_mouseState->qpcFreq.QuadPart);
                            if (ms > 0.05 && ms < 100.0) {
                                g_mouseState->dtMs.push_back(ms);
                            }
                        }
                        g_mouseState->stepAngles.push_back(std::atan2(static_cast<double>(dy), static_cast<double>(dx)));
                        g_mouseState->prevQpc = now;
                        g_mouseState->hasPrev = true;
                    }
                }
            }
        }
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

} // namespace

NetworkAuditInfo AuditNetworkAdapters() {
    NetworkAuditInfo net;
    ULONG bufLen = 32 * 1024;
    std::vector<BYTE> buf(bufLen);
    auto* addrs = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data());

    ULONG ret = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX, nullptr, addrs, &bufLen);
    if (ret == ERROR_BUFFER_OVERFLOW) {
        buf.resize(bufLen);
        addrs = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data());
        ret = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX, nullptr, addrs, &bufLen);
    }
    if (ret != NO_ERROR) {
        net.notes.push_back("GetAdaptersAddresses failed");
        return net;
    }

    static const char* kVpnKeywords[] = {
        "wintun", "wireguard", "tap-", "openvpn", "mullvad", "nord", "proton",
        "warp", "cloudflare", "tailscale", "zerotier", "radmin", "hamachi",
        "vpn", "tunnel", "anyconnect", "fortinet", "cisco"
    };
    static const char* kHypervisorNicKeywords[] = {
        "vethernet", "hyper-v", "wsl", "vmware", "virtualbox", "vbox"
    };

    for (auto* a = addrs; a != nullptr; a = a->Next) {
        if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        if (a->OperStatus != IfOperStatusUp) continue;

        std::string friendly = a->FriendlyName ? WideToUtf8(a->FriendlyName) : "";
        std::string desc = a->Description ? WideToUtf8(a->Description) : "";
        std::string combined = ToLowerAscii(friendly + " " + desc);

        bool isVpn = (a->IfType == IF_TYPE_TUNNEL || a->IfType == IF_TYPE_PPP);
        for (const char* kw : kVpnKeywords) {
            if (combined.find(kw) != std::string::npos) {
                isVpn = true;
                break;
            }
        }

        bool isVirtualSwitch = false;
        for (const char* kw : kHypervisorNicKeywords) {
            if (combined.find(kw) != std::string::npos) {
                isVirtualSwitch = true;
                break;
            }
        }

        std::string macStr = "n/a";
        if (a->PhysicalAddressLength == 6) {
            std::ostringstream oss;
            oss << std::uppercase << std::hex << std::setfill('0');
            for (ULONG i = 0; i < 6; ++i) {
                if (i) oss << ":";
                oss << std::setw(2) << static_cast<unsigned int>(a->PhysicalAddress[i]);
            }
            macStr = oss.str();
        }

        if (isVpn) {
            net.vpnTunnelAdapters++;
            net.activeVpnDetected = true;
            net.notes.push_back("Active VPN/Tunnel: " + friendly + " (" + desc + ")");
        } else if (!isVirtualSwitch && (a->IfType == IF_TYPE_ETHERNET_CSMACD || a->IfType == IF_TYPE_IEEE80211)) {
            net.physicalAdapters++;
            if (net.primaryAdapter.empty()) {
                net.primaryAdapter = desc;
                net.primaryMac = macStr;
            }
            if (a->PhysicalAddressLength == 6) {
                BYTE b0 = a->PhysicalAddress[0];
                bool allZero = true;
                for (int i = 0; i < 6; ++i) if (a->PhysicalAddress[i] != 0) allZero = false;
                // Locally-administered MAC bit on wired Ethernet (not randomized Wi-Fi)
                if (allZero || (a->IfType == IF_TYPE_ETHERNET_CSMACD && (b0 & 0x02) != 0)) {
                    net.macAnomaly = true;
                    net.notes.push_back("Locally-administered/zero MAC on wired NIC: " + macStr);
                }
            }
        }
    }

    return net;
}

InputAuditInfo AuditMouseInputWindow(int seconds) {
    InputAuditInfo res;
    if (seconds <= 0) return res;
    res.sampled = true;

    MouseSampleState state;
    QueryPerformanceFrequency(&state.qpcFreq);
    g_mouseState = &state;

    HINSTANCE hInst = GetModuleHandleW(nullptr);
    const wchar_t* clsName = L"KryRawInputAuditClass";
    WNDCLASSW wc{};
    wc.lpfnWndProc = RawInputWndProc;
    wc.hInstance = hInst;
    wc.lpszClassName = clsName;
    RegisterClassW(&wc);

    HWND hwnd = CreateWindowExW(0, clsName, L"KRYInput", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, hInst, nullptr);
    if (hwnd) {
        RAWINPUTDEVICE rid{};
        rid.usUsagePage = 0x01;
        rid.usUsage = 0x02;
        rid.dwFlags = RIDEV_INPUTSINK;
        rid.hwndTarget = hwnd;
        RegisterRawInputDevices(&rid, 1, sizeof(rid));
    }

    HHOOK hMouseHook = SetWindowsHookExW(WH_MOUSE_LL, LowLevelMouseProc, hInst, 0);

    ULONGLONG startMs = GetTickCount64();
    const ULONGLONG durationMs = static_cast<ULONGLONG>(seconds) * 1000ULL;
    MSG msg{};
    while (GetTickCount64() - startMs < durationMs) {
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        MsgWaitForMultipleObjects(0, nullptr, FALSE, 5, QS_ALLINPUT);
    }

    if (hMouseHook) UnhookWindowsHookEx(hMouseHook);
    if (hwnd) DestroyWindow(hwnd);
    UnregisterClassW(clsName, hInst);
    g_mouseState = nullptr;

    res.rawEventCount = state.rawEvents;
    res.injectedEventCount = state.injectedEvents;

    if (!state.dtMs.empty()) {
        double sumDt = 0.0;
        for (double v : state.dtMs) sumDt += v;
        double meanDt = sumDt / static_cast<double>(state.dtMs.size());
        if (meanDt > 0.01) res.estPollingHz = 1000.0 / meanDt;
    }

    if (state.stepAngles.size() >= 10) {
        double sum = 0.0;
        for (double a : state.stepAngles) sum += a;
        double mean = sum / static_cast<double>(state.stepAngles.size());
        double var = 0.0;
        for (double a : state.stepAngles) {
            double d = a - mean;
            var += d * d;
        }
        res.microJitterStdDev = std::sqrt(var / static_cast<double>(state.stepAngles.size()));
    }

    bool syntheticZeroJitter = (res.rawEventCount >= 25 && res.microJitterStdDev < 0.002);
    res.inputClean = (res.injectedEventCount == 0 && !syntheticZeroJitter);
    return res;
}

void EventFlightRecorder::Record(const std::string& source, const std::string& severity, const std::string& summary) {
    FlightEvent ev;
    ev.timestampMs = GetTickCount64();
    ev.source = source;
    ev.severity = severity;
    ev.summary = summary;
    events_.push_back(std::move(ev));
}

MicroSnapshot EventFlightRecorder::TriggerPostCheckSnapshot(const std::string& reason,
                                                            const std::string& targetModule,
                                                            const std::string& targetSha256,
                                                            const std::vector<std::string>& importedApis) const {
    MicroSnapshot ms;
    ms.triggered = true;
    ms.triggerTimestampMs = GetTickCount64();
    ms.triggerReason = reason;
    ms.targetModule = targetModule;
    ms.targetSha256 = targetSha256;
    ms.importedApis = importedApis;

    const size_t keepCount = 12;
    size_t startIdx = events_.size() > keepCount ? (events_.size() - keepCount) : 0;
    for (size_t i = startIdx; i < events_.size(); ++i) {
        ms.trail60s.push_back(events_[i]);
    }
    return ms;
}

} // namespace kry
