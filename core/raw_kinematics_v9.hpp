#pragma once
#include "../include/kry_protocol.hpp"

namespace kry {

// Anti-Spoofing 9.0 Modular Raw Input & HID-to-Silicon Crystal Sync Engine
// ------------------------------------------------------------------------
// Pure Ring-3, Zero Admin, Zero Hooks, Zero Keylogging (discards VKey/MakeCode immediately!).
// Captures a short non-blocking WM_INPUT (RIDEV_INPUTSINK) window on a message-only HWND to:
//   1) Measure physical USB mouse polling rate (Hz) & crystal ppm vs QPC
//   2) Detect simultaneous dual-hDevice HID injection (e.g. physical mouse + KMBox/Arduino/Makcu!)
//   3) Compute physiological 8-12 Hz wrist micro-tremor DFT band energy
//   4) Produce dual ambient vs active/combat 64-d behavioral windows for Self-Kinematic Bifurcation
void CollectRawKinematicsAndHidSyncV9(AntiSpooferReport& rep, int captureMs = 180);

} // namespace kry
