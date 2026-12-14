#pragma once
#include "../include/kry_protocol.hpp"

namespace kry {

// Anti-Spoofing 8.0 — Zero-PII 64-d Human Behavioral DNA Collector (Pure Ring-3, No Keylogging!)
// Collects 6 non-PII behavioral modalities:
//   [0..15]  Pointer Micro-Kinematics (velocity, jerk d3x/dt3, curvature, overshoot, click dwell, hand anisotropy)
//   [16..29] Zero-Content Keystroke Rhythm Biomechanics (dwell/flight timing geometry, rollover — NEVER key characters!)
//   [30..37] Scroll & Focus-Switch Cadence
//   [38..45] Circadian & Session Rhythm (circular sin/cos hour, TZ offset, session duration)
//   [46..55] Live Non-PII Windows Ergonomics (mouse speed/accel, wheel lines, dblclick ms, kbd repeat, DPI, layouts, theme)
//   [56..63] Motor Maturity, Session Consistency & Physiological 8-12Hz Micro-Tremor Naturalness
void CollectHumanBehavioralDnaV8(AntiSpooferReport& rep);

} // namespace kry
