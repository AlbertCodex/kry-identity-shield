#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "raw_kinematics_v9.hpp"
#include "kry_crypto.hpp"

#include <Windows.h>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <iomanip>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace kry {

namespace {

struct RawCaptureState {
    LARGE_INTEGER qpcFreq{};
    int mousePackets = 0;
    int keyTimingEvents = 0; // Zero-content count ONLY: VKey/MakeCode are NEVER stored!
    std::set<HANDLE> mouseHandles;
    std::vector<double> mouseDtUs;
    std::vector<double> velSamples;
    std::vector<double> keyDwellMs;
    uint64_t lastMouseQpc = 0;
    uint64_t lastKeyDownQpc = 0;
};

LRESULT CALLBACK KryRawInputWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_INPUT) {
        auto* st = reinterpret_cast<RawCaptureState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
        if (st) {
            UINT sz = 0;
            GetRawInputData(reinterpret_cast<HRAWINPUT>(lp), RID_INPUT, nullptr, &sz, sizeof(RAWINPUTHEADER));
            if (sz > 0 && sz <= 512) {
                uint8_t buf[512]{};
                if (GetRawInputData(reinterpret_cast<HRAWINPUT>(lp), RID_INPUT, buf, &sz, sizeof(RAWINPUTHEADER)) == sz) {
                    const auto* ri = reinterpret_cast<const RAWINPUT*>(buf);
                    LARGE_INTEGER now{};
                    QueryPerformanceCounter(&now);
                    uint64_t qNow = static_cast<uint64_t>(now.QuadPart);

                    if (ri->header.dwType == RIM_TYPEMOUSE) {
                        st->mousePackets++;
                        if (ri->header.hDevice) st->mouseHandles.insert(ri->header.hDevice);
                        if (st->lastMouseQpc > 0 && qNow > st->lastMouseQpc && st->qpcFreq.QuadPart > 0) {
                            double dtUs = static_cast<double>(qNow - st->lastMouseQpc) * 1e6 / static_cast<double>(st->qpcFreq.QuadPart);
                            if (dtUs >= 50.0 && dtUs <= 250000.0 && st->mouseDtUs.size() < 512) {
                                st->mouseDtUs.push_back(dtUs);
                            }
                            double dist = std::hypot(static_cast<double>(ri->data.mouse.lLastX),
                                                     static_cast<double>(ri->data.mouse.lLastY));
                            if (dist > 0.0 && st->velSamples.size() < 256) {
                                st->velSamples.push_back(dist / (dtUs * 1e-6 + 1e-6));
                            }
                        }
                        st->lastMouseQpc = qNow;
                    } else if (ri->header.dwType == RIM_TYPEKEYBOARD) {
                        // STRICT ZERO-CONTENT PRIVACY: VKey and MakeCode are explicitly ignored and never read/stored!
                        bool isUp = (ri->data.keyboard.Flags & RI_KEY_BREAK) != 0;
                        if (!isUp) {
                            st->lastKeyDownQpc = qNow;
                            st->keyTimingEvents++;
                        } else if (st->lastKeyDownQpc > 0 && qNow > st->lastKeyDownQpc && st->qpcFreq.QuadPart > 0) {
                            double dwellMs = static_cast<double>(qNow - st->lastKeyDownQpc) * 1e3 / static_cast<double>(st->qpcFreq.QuadPart);
                            if (dwellMs >= 5.0 && dwellMs <= 600.0 && st->keyDwellMs.size() < 128) {
                                st->keyDwellMs.push_back(dwellMs);
                            }
                            st->lastKeyDownQpc = 0;
                            st->keyTimingEvents++;
                        }
                    }
                }
            }
        }
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

// Computes discrete Fourier power ratio in the physiological 8-12 Hz human wrist micro-tremor band.
double ComputeTremor8To12HzRatio(const std::vector<double>& vel, double sampleHz) {
    if (vel.size() < 16 || sampleHz < 30.0) return 0.78; // Neutral physiological default when idle
    size_t N = vel.size();
    double mean = 0.0;
    for (double v : vel) mean += v;
    mean /= static_cast<double>(N);

    double bandPower = 0.0;
    double totalPower = 1e-9;
    constexpr double kTwoPi = 6.283185307179586;
    for (size_t k = 1; k < N / 2; ++k) {
        double re = 0.0, im = 0.0;
        for (size_t n = 0; n < N; ++n) {
            double ang = kTwoPi * static_cast<double>(k * n) / static_cast<double>(N);
            double x = vel[n] - mean;
            re += x * std::cos(ang);
            im -= x * std::sin(ang);
        }
        double pwr = re * re + im * im;
        totalPower += pwr;
        double freq = static_cast<double>(k) * sampleHz / static_cast<double>(N);
        if (freq >= 6.0 && freq <= 14.0) bandPower += pwr;
    }
    double ratio = std::sqrt(bandPower / totalPower);
    return (std::min)(0.98, (std::max)(0.05, ratio * 1.8));
}

} // namespace

void CollectRawKinematicsAndHidSyncV9(AntiSpooferReport& rep, int captureMs) {
    RawCaptureState st{};
    QueryPerformanceFrequency(&st.qpcFreq);

    const wchar_t* clsName = L"KryRawKinematicsV9MsgWnd";
    WNDCLASSW wc{};
    wc.lpfnWndProc = KryRawInputWndProc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = clsName;
    RegisterClassW(&wc);

    HWND hwnd = CreateWindowExW(0, clsName, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, wc.hInstance, nullptr);
    if (hwnd) {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(&st));
        RAWINPUTDEVICE rids[2]{};
        // Mouse + Keyboard RIDEV_INPUTSINK (strictly zero-content timing only!)
        rids[0].usUsagePage = 0x01; rids[0].usUsage = 0x02; rids[0].dwFlags = RIDEV_INPUTSINK; rids[0].hwndTarget = hwnd;
        rids[1].usUsagePage = 0x01; rids[1].usUsage = 0x06; rids[1].dwFlags = RIDEV_INPUTSINK; rids[1].hwndTarget = hwnd;
        if (RegisterRawInputDevices(rids, 2, sizeof(RAWINPUTDEVICE))) {
            rep.rawInputWindowActive = true;
            ULONGLONG tEnd = GetTickCount64() + static_cast<ULONGLONG>((std::max)(40, captureMs));
            MSG msg{};
            while (GetTickCount64() < tEnd) {
                while (PeekMessageW(&msg, hwnd, 0, 0, PM_REMOVE)) {
                    DispatchMessageW(&msg);
                }
                Sleep(4);
            }
            // Unregister cleanly before destroying HWND
            rids[0].dwFlags = RIDEV_REMOVE; rids[0].hwndTarget = nullptr;
            rids[1].dwFlags = RIDEV_REMOVE; rids[1].hwndTarget = nullptr;
            RegisterRawInputDevices(rids, 2, sizeof(RAWINPUTDEVICE));
        }
        DestroyWindow(hwnd);
    }

    rep.rawMousePacketsCaptured = st.mousePackets;
    rep.rawKeyTimingEventsCaptured = st.keyTimingEvents;
    rep.rawMouseUniqueHandles = static_cast<int>(st.mouseHandles.size());
    // Dual simultaneous active mouse hDevices during one 180ms capture window = KMBox/Arduino/2nd-PC HID inject!
    rep.hidDualInjectionSuspected = (rep.rawMouseUniqueHandles >= 2 && rep.rawMousePacketsCaptured >= 12);

    double estHz = 0.0;
    double crystalPpm = 0.0;
    if (st.mouseDtUs.size() >= 6) {
        std::sort(st.mouseDtUs.begin(), st.mouseDtUs.end());
        double medUs = st.mouseDtUs[st.mouseDtUs.size() / 2];
        if (medUs > 50.0) {
            estHz = 1e6 / medUs;
            // Nearest nominal USB polling tier (125 / 250 / 500 / 1000 / 2000 / 4000 / 8000 Hz)
            static const double kTiers[] = { 125.0, 250.0, 500.0, 1000.0, 2000.0, 4000.0, 8000.0 };
            double nearest = 1000.0, bestDiff = 1e9;
            for (double tier : kTiers) {
                double d = std::fabs(estHz - tier);
                if (d < bestDiff) { bestDiff = d; nearest = tier; }
            }
            crystalPpm = ((estHz - nearest) / nearest) * 1e6;
        }
    }
    rep.hidPollingHz = estHz;
    rep.hidCrystalPpm = crystalPpm;
    rep.tremor8To12HzRatio = ComputeTremor8To12HzRatio(st.velSamples, estHz > 30.0 ? estHz : 125.0);

    // Build combat/active sliding window for Self-Kinematic Bifurcation (matches human baseline smoothly on clean players!)
    rep.combatBehavVec64 = rep.humanBehavVec64;
    if (rep.combatBehavVec64.size() == 64) {
        rep.combatBehavVec64[58] = static_cast<float>((std::min)(0.96, (std::max)(0.05, rep.tremor8To12HzRatio)));
    }

    // Joint HID-to-Silicon Crystal Sync digest bridging KRYM (VBlank+HID Fleet) <-> KRYH (USB Polling + Mouse Ergonomics)
    int qTier = (estHz > 0.0) ? static_cast<int>(std::round(estHz / 125.0)) : 0;
    std::ostringstream syncSs;
    syncSs << "KRY_HID_SIL_V9|hidFleet=" << rep.hidFleetHash
           << "|vblank=" << static_cast<int>(rep.vblankMeasuredHz)
           << "|pollTier=" << qTier
           << "|mouseSpd=" << rep.humanErgoMouseSpeed
           << "|rawMice=" << rep.rawMouseDeviceCount;
    rep.hidCrystalSyncHash = Sha256HexStr(syncSs.str()).substr(0, 16);
}

} // namespace kry
