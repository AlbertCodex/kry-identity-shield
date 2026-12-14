#include "trust_engine.hpp"
#include <algorithm>
#include <cctype>
#include <cmath>
#include <fstream>
#include <sstream>

namespace kry {

namespace {

int ClampScore(int v) {
    return (std::max)(0, (std::min)(100, v));
}

std::string ToLowerAscii(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string Trim(std::string s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.erase(s.begin());
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.pop_back();
    return s;
}

} // namespace

AggressivenessPolicy MakePresetPolicy(AggressivenessLevel lvl) {
    AggressivenessPolicy p;
    p.level = lvl;
    p.banOnlyOn100PctProof = true;
    switch (lvl) {
        case AggressivenessLevel::Relaxed:
            p.minTrustAllowRanked     = 65;
            p.minTrustQuarantine      = 45;
            p.minTrustGateRemediation = 30;
            p.worstCategoryDragPct    = 35;
            p.minDeviceTrustRequired  = 45;
            p.requireCleanLegacyDrivers = false;
            p.requireNoRandomExeLoaders = false;
            p.requireStrictNetwork    = false;
            break;
        case AggressivenessLevel::Balanced:
            p.minTrustAllowRanked     = 75;
            p.minTrustQuarantine      = 55;
            p.minTrustGateRemediation = 40;
            p.worstCategoryDragPct    = 45;
            p.minDeviceTrustRequired  = 60;
            p.requireCleanLegacyDrivers = true;
            p.requireNoRandomExeLoaders = true;
            p.requireStrictNetwork    = false;
            break;
        case AggressivenessLevel::Competitive:
            p.minTrustAllowRanked     = 82;
            p.minTrustQuarantine      = 60;
            p.minTrustGateRemediation = 45;
            p.worstCategoryDragPct    = 55;
            p.minDeviceTrustRequired  = 70;
            p.requireCleanLegacyDrivers = true;
            p.requireNoRandomExeLoaders = true;
            p.requireStrictNetwork    = false;
            break;
        case AggressivenessLevel::Hardcore:
            p.minTrustAllowRanked     = 90;
            p.minTrustQuarantine      = 72;
            p.minTrustGateRemediation = 58;
            p.worstCategoryDragPct    = 65;
            p.minDeviceTrustRequired  = 80;
            p.requireCleanLegacyDrivers = true;
            p.requireNoRandomExeLoaders = true;
            p.requireStrictNetwork    = true;
            break;
    }
    return p;
}

AggressivenessLevel ParseAggressivenessLevel(const std::string& name) {
    std::string s = ToLowerAscii(Trim(name));
    if (s == "relaxed" || s == "low" || s == "0")     return AggressivenessLevel::Relaxed;
    if (s == "balanced" || s == "med" || s == "1")    return AggressivenessLevel::Balanced;
    if (s == "hardcore" || s == "max" || s == "3")    return AggressivenessLevel::Hardcore;
    return AggressivenessLevel::Competitive;
}

bool LoadPolicyFromIni(const std::string& path, AggressivenessPolicy& out) {
    std::ifstream ifs(path);
    if (!ifs.is_open()) return false;
    out = MakePresetPolicy(AggressivenessLevel::Competitive);
    std::string line;
    while (std::getline(ifs, line)) {
        auto hash = line.find('#');
        if (hash != std::string::npos) line = line.substr(0, hash);
        auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = ToLowerAscii(Trim(line.substr(0, eq)));
        std::string v = Trim(line.substr(eq + 1));
        if (k == "preset") out = MakePresetPolicy(ParseAggressivenessLevel(v));
        else if (k == "mintrustallowranked")     out.minTrustAllowRanked = std::stoi(v);
        else if (k == "mintrustquarantine")      out.minTrustQuarantine = std::stoi(v);
        else if (k == "mintrustgateremediation") out.minTrustGateRemediation = std::stoi(v);
        else if (k == "worstcategorydragpct")    out.worstCategoryDragPct = std::stoi(v);
        else if (k == "mindevicetrustrequired")  out.minDeviceTrustRequired = std::stoi(v);
        else if (k == "requirecleanlegacydrivers") out.requireCleanLegacyDrivers = (v == "1" || ToLowerAscii(v) == "true");
        else if (k == "requirenorandomexeloaders") out.requireNoRandomExeLoaders = (v == "1" || ToLowerAscii(v) == "true");
        else if (k == "requirestrictnetwork")    out.requireStrictNetwork = (v == "1" || ToLowerAscii(v) == "true");
        else if (k == "banonlyon100pctproof")    out.banOnlyOn100PctProof = (v == "1" || ToLowerAscii(v) == "true");
    }
    return true;
}

bool SavePolicyToIni(const std::string& path, const AggressivenessPolicy& p) {
    std::ofstream ofs(path, std::ios::trunc);
    if (!ofs.is_open()) return false;
    ofs << "# KRY Anti-Cheat Policy Config (User-Mode First / Tunable Aggressiveness)\n"
        << "preset=" << AggressivenessName(p.level) << "\n"
        << "minTrustAllowRanked=" << p.minTrustAllowRanked << "\n"
        << "minTrustQuarantine=" << p.minTrustQuarantine << "\n"
        << "minTrustGateRemediation=" << p.minTrustGateRemediation << "\n"
        << "worstCategoryDragPct=" << p.worstCategoryDragPct << "\n"
        << "minDeviceTrustRequired=" << p.minDeviceTrustRequired << "\n"
        << "requireCleanLegacyDrivers=" << (p.requireCleanLegacyDrivers ? 1 : 0) << "\n"
        << "requireNoRandomExeLoaders=" << (p.requireNoRandomExeLoaders ? 1 : 0) << "\n"
        << "requireStrictNetwork=" << (p.requireStrictNetwork ? 1 : 0) << "\n"
        << "banOnlyOn100PctProof=" << (p.banOnlyOn100PctProof ? 1 : 0) << "\n";
    return true;
}

TrustScoreBreakdown TrustEngine::EvaluateScore(const TelemetryBundle& t) const {
    TrustScoreBreakdown b;

    // 1. Hardware & Firmware Integrity + Per-Device Arbitrary-Code Trust
    int hw = 100;
    int worstDev = 100;
    int hwAnomalies = 0;
    for (const auto& d : t.devices) {
        if (d.codeCapable && d.deviceTrustScore < worstDev) {
            worstDev = d.deviceTrustScore;
        }
        if (d.anomalous) hwAnomalies++;
    }
    b.deviceWorstScore = ClampScore(worstDev);

    hw -= (std::min)(40, hwAnomalies * 12);
    if (t.attestation.fw.smbiosReadable && !t.attestation.fw.smbiosClean) {
        hw -= 18;
        hw -= (std::min)(15, static_cast<int>(t.attestation.fw.smbiosAnomalies.size()) * 5);
    }
    if (!t.attestation.fw.latencyBareMetalOk) hw -= 20;
    if (t.secondhandHardwareHistory)        hw -= 15;
    if (!t.antiSpoofer.smbiosMatchesReg || !t.antiSpoofer.smbiosMatchesWmi) hw -= 25;
    if (!t.antiSpoofer.smbiosGrammarOk)       hw -= 20;
    if (!t.antiSpoofer.pcr1MatchesLiveSmbios) hw -= 35;
    if (!t.antiSpoofer.vendorSilhouetteClean) hw -= 35;
    if (!t.antiSpoofer.cpuCrossMatch)         hw -= 25;
    if (t.antiSpoofer.storageCrossMismatch)   hw -= 30;
    if (t.antiSpoofer.nicMacSpoofed)          hw -= 25;
    if (t.antiSpoofer.cleanerWipeSuspected)   hw -= 25;
    if (t.antiSpoofer.setupApiWiped || t.antiSpoofer.winsatCleanerWipe) hw -= 22;
    if (t.antiSpoofer.winsatHardwareConflict) hw -= 25;
    if (t.antiSpoofer.fuzzyBanCheck.linkedToBan) hw -= 45;
    if (!t.antiSpoofer.spooferArtifacts.empty()) {
        hw -= (std::min)(40, static_cast<int>(t.antiSpoofer.spooferArtifacts.size()) * 25);
    }
    b.hardwareScore = ClampScore(hw);
    b.hwidScore = b.hardwareScore;

    // 2. Platform / Boot / TPM / Hypervisor / Syscall Attestation
    int plat = 100;
    if (!t.attestation.uefiMode)          plat -= 25;
    if (!t.attestation.secureBootOn)      plat -= 20;
    if (!t.attestation.tpmPresent)        plat -= 30;
    else if (!t.attestation.tpmReady)     plat -= 10;
    if (t.attestation.tcg12DowngradeSeen) plat -= 20;
    if (!t.attestation.hvciRunning)       plat -= 10;
    if (!t.attestation.iommuDmaProt)      plat -= (t.attestation.fw.acpiIommuTableFound ? 8 : 14);
    if (!t.attestation.crossClockOk)      plat -= 35;
    if (t.attestation.hv.rogueHypervisorSuspected) plat -= (std::min)(55, t.attestation.hv.hvRiskScore);
    if (t.shield.ntdllChecked && !t.shield.ntdllClean) plat -= 40;
    b.platformScore = ClampScore(plat);

    // 3. Kernel Driver Strict Allowlist + Legacy/CVE Driver Detection (catches pstrip64-class drivers even under HVCI)
    int kern = 100;
    int byovdCount = 0;
    int ancientCveCount = 0;
    int unsignedDrv = 0;
    int nonAllowlistedDrv = 0;
    for (const auto& drv : t.drivers) {
        if (drv.flaggedLegacyByovd) {
            byovdCount++;
            kern -= 38;
        } else if (drv.ancientOrCveVulnerable) {
            ancientCveCount++;
            kern -= 22;
        } else if (!drv.signedMicrosoftOrVendor) {
            unsignedDrv++;
            kern -= 25;
        } else if (!drv.inStrictAllowlist) {
            nonAllowlistedDrv++;
        }
    }
    kern -= (std::min)(10, nonAllowlistedDrv * 2);

    // 3b. Ring-0 Kernel X-Ray Dynamic Penalties (Anti-Cheat 2.0 Zero-FP Strangulation)
    bool r0Active = (t.kernelXray.driverConnected || t.kernelXray.simulatedRing0);
    if (r0Active) {
        const auto& kr = t.kernelXray.report;
        if (kr.nmiUnbackedRipCount > 0)    kern -= 85;
        if (kr.unbackedSysThreadCount > 0) kern -= 75;
        if (kr.irpHookedDriverCount > 0 || kr.irpHookMask != 0 ||
            kr.irpInlineHookedCount > 0 || kr.irpInlineHookMask != 0) {
            kern -= 70;
            hw   -= 55;
            b.hardwareScore = ClampScore(hw);
            b.hwidScore     = b.hardwareScore;
        }
        if (kr.remoteThreadInjectCount > 0) kern -= 60;
        if (kr.obThreadStrippedCount > 0)   kern -= (std::min)(55, static_cast<int>(kr.obThreadStrippedCount) * 18);
        // Zero-FP: 1..2 accidental overlay/tool handles gently nudge score without banning; persistent assault tanks it
        if (kr.obStrippedHandleCount > 2) {
            kern -= (std::min)(50, static_cast<int>(kr.obStrippedHandleCount) * 12);
        } else if (kr.obStrippedHandleCount > 0) {
            kern -= static_cast<int>(kr.obStrippedHandleCount) * 4;
        }
        if (kr.gameRwxRegions > 0)          kern -= (std::min)(50, static_cast<int>(kr.gameRwxRegions) * 16);
        if (kr.byovdImageLoadCount > 0 || kr.byovdServiceResidualCount > 0) {
            byovdCount += static_cast<int>(kr.byovdImageLoadCount + kr.byovdServiceResidualCount);
            kern -= 35;
        }
        if (kr.kdDebuggerAttached != 0) {
            kern -= 35;
            plat -= 30;
            b.platformScore = ClampScore(plat);
        }
        if (kr.dseTamperSuspected != 0) {
            kern -= 40;
            plat -= 35;
            b.platformScore = ClampScore(plat);
        }
        if (kr.cr0WpEnabled == 0 || (kr.selfIntegrityIntact == 0 && kr.selfCodeHash32 != 0) || kr.kernelDr7Active != 0) {
            kern -= 80;
        }
        if (kr.hvPresentBit != 0 && kr.kernelRdtscCpuidCycles >= 1800) {
            plat -= 65;
            b.platformScore = ClampScore(plat);
        }
        if (kr.pcieFpgaSuspectCount > 0 || (kr.pcieDmaRiskFlags & (KRY_DMA_FPGA_VENDOR_FOUND | KRY_DMA_UNVERIFIED_BUSMSTR)) != 0) {
            kern -= 30;
            b.deviceWorstScore = (std::min)(b.deviceWorstScore, 30);
        }
        if (kr.fltBlockedTamperWrites > 0) {
            kern -= 65;
        }
        if (t.kernelXray.hwTruthMismatch) {
            hw   -= 60;
            kern -= 55;
            b.hardwareScore = ClampScore(hw);
            b.hwidScore     = b.hardwareScore;
        }
    }
    b.kernelScore = ClampScore(kern);

    // 4. Environment & Shady Random-Name Executable Analyzer (fgjej439jsdm.exe etc.)
    int env = 100;
    int overlayPenalty = 0;
    for (const auto& ov : t.overlays) {
        if (ov.suspicious) overlayPenalty += (ov.signedBinary ? 12 : 22);
    }
    env -= (std::min)(40, overlayPenalty);

    // Dormant files on disk alone NEVER lock out Ranked; only active threat/injection capability triggers score penalty
    int diskPenalty = 0;
    for (const auto& bin : t.envBinaries) {
        if (!bin.signedBinary && (bin.gibberishName || bin.packedOrCrypted) && bin.suspiciousImports.size() >= 2) {
            diskPenalty += 10;
        }
    }
    env -= (std::min)(15, diskPenalty);

    int procPenalty = 0;
    for (const auto& p : t.runningProcesses) {
        bool highConfLoader = !p.signedBinary &&
            ((p.gibberishName && (p.packedOrCrypted || p.suspiciousImports.size() >= 2)) ||
             (p.packedOrCrypted && p.suspiciousImports.size() >= 2) ||
             p.anomalyScore >= 72);
        if (highConfLoader) {
            procPenalty += (std::max)(35, p.anomalyScore / 2);
        } else if (!p.signedBinary && p.anomalyScore >= 55 && !p.suspiciousImports.empty()) {
            // Soft advisory note for unsigned dev/utility binaries not touching the game process
            procPenalty += 6;
        }
    }
    env -= (std::min)(50, procPenalty);

    if (t.input.sampled) {
        if (t.input.injectedEventCount > 0) env -= 30;
        if (!t.input.inputClean) env -= 15;
    }
    if (t.shield.privateExecRegions > 0)    env -= (std::min)(35, t.shield.privateExecRegions * 15);
    if (t.shield.suspiciousThreads > 0)     env -= 25;
    if (t.shield.hwbpThreads > 0)           env -= 30;
    if (t.shield.suspiciousHandleCount > 0) env -= 25;
    if (t.shield.captureCardDetected)       env -= 15;
    if (!t.shield.dnsFlaggedDomains.empty()) env -= 15;
    if (t.shield.etwBlindingDetected)        env -= 65;
    if (t.shield.hydraMinePagesTripped > 0)  env -= 75;
    if (t.shield.ropReturnSpoofViolations > 0) env -= 70;
    if (t.shield.externalGpuComputeSuspects > 0) env -= 12; // Soft watch only -> NEVER bans Blender/renderers!
    if (r0Active) {
        if (t.kernelXray.report.fltBlockedTamperWrites > 0) env -= 45;
        if (t.kernelXray.report.fltSuspiciousSysOrDllDrops > 0) {
            // Soft watch only: never false-ban over a Temp/Downloads file drop without execution!
            env -= (std::min)(12, static_cast<int>(t.kernelXray.report.fltSuspiciousSysOrDllDrops) * 5);
        }
    }
    b.environmentScore = ClampScore(env);

    // 5. Network, IP & Subnet Reputation
    int net = t.network.ipReputationScore;
    // Clean personal VPN does NOT drop Trust Score unless paired with banned subnet or Hardcore strict network policy
    if (t.network.activeVpnDetected && (policy_.requireStrictNetwork || t.network.subnetPriorBans > 0)) {
        net -= 18;
    }
    if (t.network.datacenterOrProxy) net -= 25;
    if (t.network.subnetPriorBans > 0) net -= (std::min)(40, t.network.subnetPriorBans * 18);
    if (t.network.macAnomaly) net -= 20;
    if (t.network.physicalAdapters == 0) net -= 10;
    if (t.shield.arpSpoofSuspected) net -= 25;
    b.networkScore = ClampScore(net);
    b.networkCategoryScore = b.networkScore;

    // 6. Game-Layer Traps
    int game = 100 - t.gameTrapBreaches * 35;
    if (t.watermarkTampered) game -= 25;
    b.gameTrapScore = ClampScore(game);

    // Populate Anti-Cheat 2.0 5-Category Model
    int beh = 100 - (std::min)(45, overlayPenalty);
    if (t.input.sampled && (t.input.injectedEventCount > 0 || !t.input.inputClean)) beh -= 35;
    if (t.gameTrapBreaches > 0) beh -= t.gameTrapBreaches * 35;
    if (t.watermarkTampered) beh -= 25;
    b.behaviorScore = ClampScore(beh);

    int tel = (b.platformScore + b.kernelScore) / 2;
    if (procPenalty > 0) {
        tel -= (std::min)(45, procPenalty);
    } else if (diskPenalty > 0) {
        tel -= (std::min)(10, diskPenalty);
    }
    if (t.shield.privateExecRegions > 0 || t.shield.suspiciousHandleCount > 0) tel -= 30;
    if (t.shield.icDirectSyscallCaught > 0) tel -= 55;
    b.telemetryScore = ClampScore(tel);

    // Asymmetric Weighting (low axis scores carry disproportionately high penalty weight):
    // The WORST category pulls the overall trust score down by `worstCategoryDragPct`%.
    struct Axis { const char* name; int val; };
    Axis axes[5] = {
        { "Behavior",  b.behaviorScore },
        { "Telemetry", b.telemetryScore },
        { "HWID",      b.hwidScore },
        { "Network",   b.networkCategoryScore },
        { "Devices",   b.deviceWorstScore }
    };
    int worstIdx = 0;
    for (int i = 1; i < 5; ++i) {
        if (axes[i].val < axes[worstIdx].val) worstIdx = i;
    }
    b.lowestCategoryScore = axes[worstIdx].val;
    b.lowestCategoryName  = axes[worstIdx].name;

    int sumOther = 0;
    for (int i = 0; i < 5; ++i) {
        if (i != worstIdx) sumOther += axes[i].val;
    }
    double avgOther = static_cast<double>(sumOther) / 4.0;
    double drag = static_cast<double>(ClampScore(policy_.worstCategoryDragPct)) / 100.0;
    int total = ClampScore(static_cast<int>(std::lround(axes[worstIdx].val * drag + avgOther * (1.0 - drag))));

    // Determine whether 100% Deterministic Cheat Proof exists (ban ONLY when 100% proven!)
    std::vector<std::string> proofs;
    if (t.gameTrapBreaches >= 2)                       proofs.push_back("GAME_MEMORY_AND_HONEY_TRAP");
    if (t.shield.ntdllChecked && !t.shield.ntdllClean) proofs.push_back("NTDLL_SYSCALL_HOOK");
    if (t.shield.icDirectSyscallCaught > 0)            proofs.push_back("DIRECT_SYSCALL_OUTSIDE_NTDLL");
    if (t.shield.hwbpThreads > 0)                      proofs.push_back("HW_DEBUG_REGISTER_DR0_DR3");
    if (t.shield.etwBlindingDetected)                  proofs.push_back("R3_ETW_EVENTWRITE_BLINDING_PATCH");
    if (t.shield.hydraMinePagesTripped > 0)            proofs.push_back("R3_HYDRA_WORKINGSET_MINEFIELD_READ");
    if (t.shield.ropReturnSpoofViolations > 0)         proofs.push_back("R3_ANTI_ROP_RETURN_SPOOF_VIOLATION");
    if (t.attestation.hv.hvRiskScore >= 70)            proofs.push_back("CONFIRMED_RING_MINUS_1_DESYNC");
    if (t.antiSpoofer.spooferDetected &&
        (!t.antiSpoofer.pcr1MatchesLiveSmbios || t.antiSpoofer.fuzzyBanCheck.linkedToBan ||
         t.antiSpoofer.cleanerWipeSuspected || !t.antiSpoofer.spooferArtifacts.empty())) {
        proofs.push_back("DETERMINISTIC_SPOOF_OR_BAN_EVASION");
    }
    if ((t.kernelXray.driverConnected || t.kernelXray.simulatedRing0) &&
        t.kernelXray.deterministicKernelProof && !t.kernelXray.deterministicProofTag.empty()) {
        proofs.push_back(t.kernelXray.deterministicProofTag);
    }

    b.has100PctProof = !proofs.empty();
    if (b.has100PctProof) {
        for (size_t i = 0; i < proofs.size(); ++i) {
            if (i) b.proofDescription += "+";
            b.proofDescription += proofs[i];
        }
        total = (std::min)(total, 25);
    } else if (total > policy_.minTrustGateRemediation &&
               (byovdCount > 0 || (policy_.requireCleanLegacyDrivers && ancientCveCount > 0) ||
                (policy_.requireNoRandomExeLoaders && procPenalty >= 30))) {
        // Low-trust penalty WITHOUT false-banning!
        total = (std::min)(total, policy_.minTrustQuarantine - 5);
    }

    b.totalScore = total;
    if (b.has100PctProof || total < 30) {
        b.tier = TrustTier::Red;
    } else if (total < policy_.minTrustQuarantine) {
        b.tier = TrustTier::Orange;
    } else if (total < policy_.minTrustAllowRanked) {
        b.tier = TrustTier::Yellow;
    } else {
        b.tier = TrustTier::Green;
    }
    return b;
}

PolicyDecision TrustEngine::DecidePolicy(const TelemetryBundle& t, const TrustScoreBreakdown& score, uint32_t sessionSeed) const {
    PolicyDecision p;
    p.tier = score.tier;
    p.requireTpmQuote = true;
    p.canPlayAfterRemediation = !score.has100PctProof;

    // Generate clear, concrete Remediation Directives ("prosim otklyuchit' / obnovit'")
    for (const auto& d : t.devices) {
        if (d.codeCapable && d.deviceTrustScore < policy_.minDeviceTrustRequired) {
            p.reasons.push_back("Low-Trust Device [" + d.category + "] (" + std::to_string(d.deviceTrustScore) + "/100): " + d.name);
            p.remediationActions.push_back("DISABLE/UNPLUG device '" + d.name + "' (trust=" +
                                           std::to_string(d.deviceTrustScore) + "/100: " + d.trustReason + ")");
        }
    }

    for (const auto& drv : t.drivers) {
        if (drv.flaggedLegacyByovd || (policy_.requireCleanLegacyDrivers && drv.ancientOrCveVulnerable)) {
            std::string desc = drv.vulnerabilityReason.empty() ? "Vulnerable Ring-0 driver" : drv.vulnerabilityReason;
            p.reasons.push_back("Ring-0 Driver Risk: " + drv.name + " (" + desc + ")");
            p.remediationActions.push_back("UNLOAD/UPDATE Ring-0 driver '" + drv.name + "' (" + desc + ")");
        } else if (!drv.signedMicrosoftOrVendor) {
            p.reasons.push_back("Unsigned kernel driver: " + drv.name);
            p.remediationActions.push_back("DISABLE unsigned driver '" + drv.name + "' and enable DSE");
        }
    }

    auto emitExeRemediation = [&](const EnvBinaryFinding& bin, const char* src) {
        // Never gate players over dormant disk files or clean developer tools lacking cheat/injector capability
        bool activeThreat = bin.isRunningProcess && !bin.signedBinary &&
                            (bin.gibberishName || (bin.packedOrCrypted && !bin.suspiciousImports.empty()) ||
                             bin.anomalyScore >= 70);
        if (activeThreat) {
            std::string tags;
            for (size_t i = 0; i < bin.exeFlags.size(); ++i) {
                if (i) tags += ",";
                tags += bin.exeFlags[i];
            }
            p.reasons.push_back(std::string(src) + " Shady EXE: " + bin.fileName + " (risk=" +
                                std::to_string(bin.anomalyScore) + "/100, " + tags + ")");
            if (policy_.requireNoRandomExeLoaders) {
                p.remediationActions.push_back("CLOSE/REMOVE suspicious binary '" + bin.fileName +
                                               "' (risk=" + std::to_string(bin.anomalyScore) + "/100: " + tags + ")");
            }
        }
    };
    for (const auto& proc : t.runningProcesses) emitExeRemediation(proc, "Running");
    for (const auto& disk : t.envBinaries)      emitExeRemediation(disk, "Disk");

    if (t.network.activeVpnDetected) {
        p.reasons.push_back("Active VPN/Tunnel adapter (" + std::to_string(t.network.vpnTunnelAdapters) + ")");
        if (policy_.requireStrictNetwork || (t.network.subnetPriorBans > 0 && score.totalScore < policy_.minTrustAllowRanked)) {
            p.remediationActions.push_back("DISABLE active VPN / tunnel adapters (" + t.network.primaryAdapter + ")");
        }
    }
    if (t.network.subnetPriorBans > 0) {
        p.reasons.push_back("Network /24 subnet has " + std::to_string(t.network.subnetPriorBans) + " prior ban(s)");
    }
    if (!t.attestation.hvciRunning) {
        p.reasons.push_back("Memory Integrity (HVCI) is OFF");
        if (score.totalScore < policy_.minTrustAllowRanked) {
            p.remediationActions.push_back("ENABLE Windows Core Isolation / Memory Integrity (HVCI)");
        }
    }
    if (!t.attestation.secureBootOn) {
        p.reasons.push_back("UEFI Secure Boot is OFF");
        if (score.totalScore < policy_.minTrustAllowRanked) {
            p.remediationActions.push_back("ENABLE UEFI Secure Boot in BIOS");
        }
    }
    for (const auto& hvf : t.attestation.hv.findings) {
        p.reasons.push_back("Ring -1 / Hypervisor: " + hvf);
    }
    if (t.kernelXray.driverConnected || t.kernelXray.simulatedRing0) {
        for (const auto& kf : t.kernelXray.findings) {
            p.reasons.push_back("Ring-0 X-Ray: " + kf);
        }
        if ((t.kernelXray.report.byovdImageLoadCount > 0 || t.kernelXray.report.byovdServiceResidualCount > 0) && !score.has100PctProof) {
            p.remediationActions.push_back("UNLOAD/REMOVE vulnerable BYOVD kernel driver or residual service detected in Ring-0");
        }
        if (t.kernelXray.report.kdDebuggerAttached != 0 && !score.has100PctProof) {
            p.remediationActions.push_back("DISABLE Windows Kernel Debugger (bcdedit /debug off) and reboot cleanly");
        }
        if (t.kernelXray.report.dseTamperSuspected != 0 && !score.has100PctProof) {
            p.remediationActions.push_back("RESTORE Windows Driver Signature Enforcement (bcdedit /set testsigning off)");
        }
        if ((t.kernelXray.report.pcieFpgaSuspectCount > 0 ||
             (t.kernelXray.report.pcieDmaRiskFlags & (KRY_DMA_FPGA_VENDOR_FOUND | KRY_DMA_UNVERIFIED_BUSMSTR)) != 0) &&
            !score.has100PctProof) {
            p.remediationActions.push_back("ENABLE BIOS IOMMU / Kernel DMA Protection & unplug unverified PCIe FPGA/DMA cards");
        }
        if ((t.kernelXray.report.obStrippedHandleCount > 2 || t.kernelXray.report.obThreadStrippedCount > 0) && !score.has100PctProof) {
            p.remediationActions.push_back("CLOSE external memory/debugger tools blocked by Ring-0 Dual ObRegisterCallbacks");
        }
        if (t.kernelXray.report.gameRwxRegions > 0 && !score.has100PctProof) {
            p.remediationActions.push_back("CLOSE third-party overlay/injector creating private RWX pages inside game memory");
        }
    }
    if (t.antiSpoofer.spooferDetected && !score.has100PctProof) {
        p.reasons.push_back("Cross-channel HWID spoofer mismatch detected");
        p.remediationActions.push_back("REVERT usermode WMI/Registry spoofer hooks before matchmaking");
    }
    if (t.shield.externalGpuComputeSuspects > 0 && !score.has100PctProof) {
        p.reasons.push_back("External GPU Compute/3D process active (" + t.shield.topExternalGpuProc +
                            " @ " + std::to_string(static_cast<int>(t.shield.maxExternalGpuUtilPct)) + "%) -> Watch Only");
    }
    if ((t.antiSpoofer.setupApiWiped || t.antiSpoofer.winsatCleanerWipe) && !score.has100PctProof) {
        p.reasons.push_back("OS Paleontology fossil log wiped (setupapi.dev.log / WinSAT) on aged Windows");
    }

    // Mode escalation & enforcement: STRICTLY NO BAN unless score.has100PctProof!
    if (score.has100PctProof) {
        p.requiredTier = EscalationTier::Tier3_BootStartELAM;
        p.action = ((sessionSeed % 3) == 0 && !t.antiSpoofer.spooferDetected)
                       ? EnforcementAction::DelayedBanWave
                       : EnforcementAction::ImmediateBan;
        p.lockRanked = true;
        p.quarantineLobby = true;
        p.gateMessages.push_back("100% DETERMINISTIC PROOF (" + score.proofDescription + ") -> Verified Sanction.");
        return p;
    }

    // Pure User-Mode First policy with Progressive Remediation Gate
    if (!p.remediationActions.empty() && score.totalScore < policy_.minTrustGateRemediation) {
        p.requiredTier = EscalationTier::Tier1_UserModeOnly;
        p.action = EnforcementAction::PreLaunchGate;
        p.lockRanked = true;
        p.requireHvci = !t.attestation.hvciRunning;
        p.requireSecureBoot = !t.attestation.secureBootOn;
        p.gateMessages.push_back("NO BAN (Unproven): Trust too low (" + std::to_string(score.totalScore) +
                                 "/100, dragged by " + score.lowestCategoryName + "=" +
                                 std::to_string(score.lowestCategoryScore) +
                                 "). Disable flagged drivers/devices/binaries below to enter.");
    } else if (score.totalScore < policy_.minTrustQuarantine) {
        p.requiredTier = EscalationTier::Tier1_UserModeOnly;
        p.action = EnforcementAction::AllowWithQuarantine;
        p.lockRanked = true;
        p.quarantineLobby = true;
        p.gateMessages.push_back("NO BAN (Low Trust " + std::to_string(score.totalScore) +
                                 "/100, lowest=" + score.lowestCategoryName + "): Placed in Low-Trust Quarantine Pool.");
        if (!p.remediationActions.empty()) {
            p.gateMessages.push_back("Apply listed remediation steps to exit quarantine and unlock Ranked.");
        }
    } else if (score.totalScore < policy_.minTrustAllowRanked) {
        p.requiredTier = EscalationTier::Tier1_UserModeOnly;
        p.action = p.remediationActions.empty() ? EnforcementAction::Allow : EnforcementAction::PreLaunchGate;
        p.lockRanked = !p.remediationActions.empty();
        p.gateMessages.push_back("Elevated Scrutiny (Trust=" + std::to_string(score.totalScore) + "/100).");
    } else {
        p.requiredTier = EscalationTier::Tier1_UserModeOnly;
        p.action = EnforcementAction::Allow;
        p.gateMessages.push_back("Clean Pure User-Mode Trust -> Standard Ranked Matchmaking Allowed.");
    }

    return p;
}

void RealtimeTrustTracker::Init(
    const AggressivenessPolicy& policy,
    int initialTrust,
    int legacyDrivers,
    bool bootLeaks,
    bool cleanerLeak,
    bool hiveAnom,
    int subnetBans) {

    policy_ = policy;
    double base = static_cast<double>(ClampScore(initialTrust));
    hwCap_  = bootLeaks ? (std::min)(base, 65.0) : 100.0;
    krnCap_ = (legacyDrivers > 0) ? 55.0 : 100.0;
    envCap_ = hiveAnom ? 72.0 : (cleanerLeak ? 78.0 : 100.0);
    netCap_ = (subnetBans > 0) ? (std::max)(25.0, 100.0 - subnetBans * 28.0) : 100.0;

    hw_  = (std::min)(100.0, hwCap_);
    krn_ = (std::min)(100.0, krnCap_);
    env_ = (std::min)(100.0, envCap_);
    beh_ = (initialTrust < 85) ? (std::max)(base, 72.0) : 100.0;
    net_ = (std::min)(100.0, netCap_);
    Step(RealtimeBeatSignal{});
}

RealtimeTrustSnapshot RealtimeTrustTracker::Step(const RealtimeBeatSignal& sig) {
    int prevTotal = last_.totalTrust;

    // Gentle clean-beat recovery (+1.5/beat capped by static session ceiling)
    auto rec = [](double v, double cap, double step) {
        return (std::min)(cap, v + step);
    };

    bool cleanBeat = !sig.ntApiSplit && sig.driversAdded == 0 && sig.hwWmiChanged == 0 &&
                     sig.sdkPrivExec == 0 && sig.sdkInputAnom == 0 && sig.clkDrift == 0 &&
                     sig.mlSpoofProb < 0.40 && sig.r0ObStripped <= 1 && sig.r0ObThreadStripped == 0 &&
                     sig.r0UnbackedThreads == 0 && sig.r0NmiUnbackedRip == 0 &&
                     sig.r0IrpHooked == 0 && sig.r0InlineDetour == 0 && sig.r0RemoteThreads == 0 &&
                     sig.r0GameRwx == 0 && sig.r0ByovdLoads == 0 && sig.r0DseTamper == 0 &&
                     sig.r0KdDebugger == 0 && sig.r0PcieDmaRisk == 0 && sig.r0HvCycles < 1800 &&
                     sig.r0SelfTamper == 0 && sig.r0FltBlocked == 0 && sig.r0FltDrop == 0 &&
                     sig.r0HwTruthMismatch == 0 && sig.uf30EtwBlinded == 0 && sig.uf30HydraHits == 0 &&
                     sig.uf30RopViolations == 0 && sig.uf30ExtGpuUtil < 18.0 && sig.uf30FossilWiped == 0 &&
                     sig.mlOodEnergy < 0.70;
    if (cleanBeat) {
        hw_  = rec(hw_,  hwCap_,  1.4);
        krn_ = rec(krn_, krnCap_, 1.5);
        env_ = rec(env_, envCap_, 1.2);
        beh_ = rec(beh_, 100.0,   1.8);
        net_ = rec(net_, netCap_, 1.5);
    }

    if (sig.ntApiSplit)       { env_ -= 45.0; hw_ -= 25.0; }
    if (sig.hiveGenealogy)    { env_ -= 14.0; }
    if (sig.driversAdded > 0) { krn_ -= 15.0 * (std::min)(2, sig.driversAdded); }
    if (sig.sdkPrivExec > 0)  { krn_ -= 24.0; }
    if (sig.hwWmiChanged > 0) { hw_  -= 26.0; }
    if (sig.macOrGwChanged > 0 && !(sig.vpnActive && sig.hwWmiChanged == 0)) {
        net_ -= 18.0;
    }
    if (sig.clkDrift > 0)     { beh_ -= 14.0; }
    if (sig.sdkInputAnom > 0) { beh_ -= 22.0; }
    if (sig.scrutinyHandles > 0 || sig.sdkOverlays > 0) {
        env_ -= 7.0;
    }
    if (sig.mlSpoofProb >= 0.45) {
        beh_ -= (sig.mlSpoofProb - 0.35) * 32.0;
    }
    // Ring-0 X-Ray real-time dynamic trust velocity (Anti-Cheat 2.0 Zero-FP Strangulation)
    if (sig.r0NmiUnbackedRip > 0)   { krn_ -= 75.0; }
    if (sig.r0UnbackedThreads > 0)  { krn_ -= 65.0; }
    if (sig.r0IrpHooked > 0 || sig.r0InlineDetour > 0) { krn_ -= 60.0; hw_ -= 50.0; }
    if (sig.r0RemoteThreads > 0)    { krn_ -= 60.0; env_ -= 35.0; }
    if (sig.r0ObThreadStripped > 0) { krn_ -= (std::min)(55.0, sig.r0ObThreadStripped * 18.0); env_ -= 18.0; }
    if (sig.r0ObStripped > 2)       { krn_ -= (std::min)(40.0, sig.r0ObStripped * 12.0); env_ -= 12.0; }
    else if (sig.r0ObStripped > 0)  { env_ -= 3.0; } // Soft Zero-FP nudge for stray overlay/monitoring handle
    if (sig.r0GameRwx > 0)          { krn_ -= (std::min)(45.0, sig.r0GameRwx * 18.0); }
    if (sig.r0ByovdLoads > 0)       { krn_ -= 30.0; }
    if (sig.r0DseTamper > 0 || sig.r0KdDebugger > 0) { krn_ -= 35.0; }
    if (sig.r0PcieDmaRisk > 0)      { hw_  -= 28.0; krn_ -= 22.0; }
    if (sig.r0HvCycles >= 1800)     { krn_ -= 55.0; beh_ -= 30.0; }
    if (sig.r0SelfTamper > 0)       { krn_ -= 85.0; }
    if (sig.r0FltBlocked > 0)       { krn_ -= 60.0; env_ -= 40.0; }
    if (sig.r0FltDrop > 0)          { env_ -= 8.0; } // Soft watch only -> no false ban
    if (sig.r0HwTruthMismatch > 0)  { hw_  -= 65.0; krn_ -= 50.0; }
    // User-First 3.0 Pure Ring-3 X-Ray + Foundation OOD Surprise Hunter
    if (sig.uf30EtwBlinded > 0)     { env_ -= 65.0; krn_ -= 40.0; }
    if (sig.uf30HydraHits > 0)      { krn_ -= 75.0; env_ -= 50.0; }
    if (sig.uf30RopViolations > 0)  { krn_ -= 70.0; env_ -= 45.0; }
    if (sig.uf30ExtGpuUtil >= 18.0 && (sig.sdkInputAnom > 0 || sig.uf30HidComBridge > 0 || sig.mlSpoofProb >= 0.45)) {
        beh_ -= 14.0; env_ -= 8.0; // Only penalize external GPU compute when paired with aim/HID/ML anomaly -> 0% FP on Blender!
    }
    if (sig.uf30FossilWiped > 0)    { hw_  -= 22.0; env_ -= 12.0; }
    if (sig.mlOodEnergy >= 0.72)    { beh_ -= (std::min)(26.0, (sig.mlOodEnergy - 0.55) * 35.0); } // OOD Surprise -> SHADOW_WATCH only!

    auto clampD = [](double x) { return (std::max)(0.0, (std::min)(100.0, x)); };
    hw_  = clampD(hw_);
    krn_ = clampD(krn_);
    env_ = clampD(env_);
    beh_ = clampD(beh_);
    net_ = clampD(net_);

    double avg = (hw_ + krn_ + env_ + beh_ + net_) / 5.0;
    double minCat = hw_;
    std::string minName = "Hardware";
    if (krn_ < minCat) { minCat = krn_; minName = "Kernel"; }
    if (env_ < minCat) { minCat = env_; minName = "Environment"; }
    if (beh_ < minCat) { minCat = beh_; minName = "Behavior/ML"; }
    if (net_ < minCat) { minCat = net_; minName = "Network"; }

    double drag = static_cast<double>(policy_.worstCategoryDragPct) / 100.0;
    int total = ClampScore(static_cast<int>(std::llround(avg * (1.0 - drag) + minCat * drag)));

    last_.hwScore          = static_cast<int>(std::llround(hw_));
    last_.kernelScore      = static_cast<int>(std::llround(krn_));
    last_.envScore         = static_cast<int>(std::llround(env_));
    last_.behaviorScore    = static_cast<int>(std::llround(beh_));
    last_.networkScore     = static_cast<int>(std::llround(net_));
    last_.minCategoryScore = static_cast<int>(std::llround(minCat));
    last_.lowestCategory   = minName;
    last_.totalTrust       = total;
    last_.trustVelocity    = static_cast<double>(total - prevTotal);

    if (total < policy_.minTrustGateRemediation) {
        last_.dynamicTier = "REALTIME_GATE";
    } else if (total < policy_.minTrustQuarantine) {
        last_.dynamicTier = "TIER-2_SCRUTINY";
    } else if (total < policy_.minTrustAllowRanked) {
        last_.dynamicTier = "SHADOW_WATCH";
    } else {
        last_.dynamicTier = "TIER-1_TRUSTED";
    }
    return last_;
}

} // namespace kry
