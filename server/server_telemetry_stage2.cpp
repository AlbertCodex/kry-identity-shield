#include "server_telemetry.hpp"
#include "server_storage.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <sstream>

namespace kry_srv {

void RunTelemetryStage2(ServerContext& srv, SOCKET cli, TelemetryEvalCtx& ctx) {
    auto& sessions        = srv.sessions;
    auto& db              = srv.db;
    auto& devLedger       = srv.devLedger;
    auto& sprtLedger      = srv.sprtLedger;
    auto& humanDb         = srv.humanDb;
    auto& mlSidecar       = srv.mlSidecar;
    int mlSidecarPort     = srv.mlSidecarPort;
    const std::string& dbPath              = srv.dbPath;
    const std::string& incidentLogPath     = srv.incidentLogPath;
    const std::string& devLedgerPath       = srv.devLedgerPath;
    const std::string& sprtPath            = srv.sprtPath;
    const std::string& dossierPath         = srv.dossierPath;
    const std::string& humanPath           = srv.humanPath;
    const std::string& privacySalt         = srv.privacySalt;
    const std::string& tenantBioHashSecret = srv.tenantBioHashSecret;
    const std::string& federatedOraclePath = srv.federatedOraclePath;
    uint64_t cooldownDays                  = srv.cooldownDays;
    bool silentWaveMode                    = srv.silentWaveMode;
    auto& srvPolicy                        = srv.srvPolicy;

    auto& kv                  = ctx.kv;
    const std::string& acc    = ctx.acc;
    auto& st                  = sessions[acc];
    int hvRisk                = ctx.hvRisk;
    const std::string& hvRatio  = ctx.hvRatio;
    const std::string& hvVendor = ctx.hvVendor;
    const std::string& vmProof  = ctx.vmProof;
    bool tpmSigVerified       = ctx.tpmSigVerified;
    const std::string& expectedCleanProof = ctx.expectedCleanProof;
    bool proofVerified        = ctx.proofVerified;
    bool& serverDetectedSpoof = ctx.serverDetectedSpoof;
    std::string& spoofReason  = ctx.spoofReason;
    bool clientReportedSpoof  = ctx.clientReportedSpoof;
    const std::string& clientSpoofWhy = ctx.clientSpoofWhy;
    HardwareRecord& rec       = ctx.rec;
    bool activePhysOk         = ctx.activePhysOk;
    bool tpmQuoteOk           = ctx.tpmQuoteOk;
    bool initChainOk          = ctx.initChainOk;
    int subnetBans            = ctx.subnetBans;
    ServerFuzzyVerdict& bestFuzzy = ctx.bestFuzzy;
    std::string& linkedAcc    = ctx.linkedAcc;
    bool directAccountBanned  = ctx.directAccountBanned;
    bool linkedVia2Hop        = ctx.linkedVia2Hop;
    bool linkedVia3Hop        = ctx.linkedVia3Hop;
    DeviceLedgerAudit& devAudit = ctx.devAudit;
    bool spooferDnaWaveHit    = ctx.spooferDnaWaveHit;
    const std::string& spooferDnaTag = ctx.spooferDnaTag;
    auto addSpoofReason = [&](const std::string& tag) { ctx.AddSpoofReason(tag); };

                // Anti-Spoofing 9.0 Joint Identity Fabric: Probabilistic vMF (mu, kappa) + Cancelable BioHash Q_tenant
                // + Self-Kinematic Bifurcation + HID-to-Silicon Dual-Inject + Hardware Evolution + 5-Node Risk Diffusion!
                std::string curDossierId = "KRYM-" + kry::Sha256HexStr(
                    rec.tpmEkHash + "|" + rec.pcieTopoHash + "|" + rec.osSid).substr(0, 14);
                bool humanBoostingAlert = false;
                bool humanBannedReturn = false;
                bool humanSmurfLinked = false;
                bool humanFarmCluster = false;
                bool humanBotGate = false;
                bool selfBifurcationAlert = false;
                bool hidDualInjectAlert = (kv["hidDual"] == "1");
                bool entangleForgeryAlert = false;
                std::string entangleCls = "GENUINE_COUPLED";
                bool reflexCryptoFailed = false;
                bool reflexNonHumanAlert = false;
                std::string reflexReason = "VERIFIED_HUMAN_REFLEX_LOOP";
                bool chronosRageToggle = false;
                std::string chronosVerdict = "CHRONOS_STABLE";
                bool federatedPriorHit = false;
                std::string federatedTokenHit = "none";
                std::array<float, 128> rawEmbForFed{};
                bool hasRawEmbForFed = false;
                std::string hwEvolutionCls = "NO_CHANGE";
                std::string smurfMainAcc = "none";
                std::string activeHumanId = "none";
                int activeHumanIdx = -1;
                int farmClusterSize = 1;
                double liveHMat = kv["hMat"].empty() ? rec.bioStab : std::stod(kv["hMat"]);
                double liveKappa = liveHMat * 24.0;
                double bestHumanCosOut = -1.0;

                if (hidDualInjectAlert) {
                    addSpoofReason("HID_CRYSTAL_DUAL_INJECTION(KMBox_Or_2ndPC_Mouse)");
                    std::cout << "[SERVER] [JOINT-FABRIC-9.0] [!] HID-TO-SILICON DUAL-INJECTION acc=" << acc
                              << " hidSync=" << (kv["hidSync"].empty() ? "none" : kv["hidSync"]) << "\n";
                    std::cout.flush();
                }

                // Anti-Spoofing 10.0 Pillar 2: Active Micro-Reflex Challenge-Response Verification
                if (!kv["reflexResp"].empty() && kv["reflexResp"] != "none") {
                    double rMed = kv["reflexMed"].empty() ? 195.0 : std::stod(kv["reflexMed"]);
                    double rStd = kv["reflexStd"].empty() ? 24.0  : std::stod(kv["reflexStd"]);
                    auto rv = kry::VerifyActiveReflexChallenge(st.reflexSeed, kv["hidSync"], rMed, rStd, kv["reflexResp"]);
                    reflexReason = rv.reason;
                    if (!rv.cryptoOk) {
                        reflexCryptoFailed = true;
                        std::cout << "[SERVER] [ENTANGLED-10.0] [!!!] ACTIVE REFLEX REPLAY FORGERY acc=" << acc
                                  << " reason=" << rv.reason << "\n";
                        std::cout.flush();
                    } else if (!rv.humanLoopOk) {
                        reflexNonHumanAlert = true;
                        addSpoofReason(rv.reason);
                        std::cout << "[SERVER] [ENTANGLED-10.0] [!] ACTIVE REFLEX NON-HUMAN LOOP acc=" << acc
                                  << " reason=" << rv.reason << "\n";
                        std::cout.flush();
                    }
                }

                // Anti-Spoofing 12.0 Flagship 34.4M SwiGLU Transformer: KryTitanSpoofNetV12 (96-d + MAE-OOD Zero-Day!)
                bool titanOodShadow = false;
                std::string titanOodTag = "TITAN_V12_CLEAN";
                if (mlSidecarPort > 0 && !kv["titan96"].empty()) {
                    auto tr = mlSidecar.InferTitanV12(acc, kv["titan96"]);
                    if (tr.ok) {
                        if (tr.band == "TITAN_V12_SPOOF_GATE" && tr.prob >= 0.85) {
                            addSpoofReason("TITAN_V12_34M:" + tr.clsName + "(" + tr.topPairs + ")");
                            st.sprtLlr = (std::min)(12.0, st.sprtLlr + 4.0);
                            std::cout << "[SERVER] [TITAN-V12-34M] [!] SPOOF_DETECTED acc=" << acc
                                      << " cls=" << tr.clsName << " p=" << std::fixed << std::setprecision(4) << tr.prob
                                      << " ood=" << std::setprecision(2) << tr.oodEnergy
                                      << " subsys=" << tr.topPairs << " (" << tr.latencyMs << "ms)\n";
                            std::cout.flush();
                        } else if (tr.band == "TITAN_V12_OOD_SHADOW_WATCH") {
                            titanOodShadow = true;
                            titanOodTag = "TITAN_V12_ZERODAY_OOD(" + tr.topPairs + ")";
                            st.quarantinedTier2 = true;
                            st.adaptiveHoneypot = true;
                            st.sprtLlr = (std::min)(12.0, st.sprtLlr + 3.0);
                            std::cout << "[SERVER] [TITAN-V12-34M] [!] ZERODAY_OOD_SHADOW_WATCH acc=" << acc
                                      << " cls=" << tr.clsName << " p=" << std::fixed << std::setprecision(4) << tr.prob
                                      << " ood=" << std::setprecision(2) << tr.oodEnergy
                                      << " subsys=" << tr.topPairs << " -> QUARANTINE+HONEYPOT (NO FALSE BAN!)\n";
                            std::cout.flush();
                        }
                    }
                }

                // Anti-Spoofing 10.0 Pillar 1: CLIP-Style KryEntangledNet (KRYM 32-d <-> KRYH 64-d Alignment!)
                if (mlSidecarPort > 0 && !kv["hwEnv32"].empty() && !kv["behav64"].empty()) {
                    auto er = mlSidecar.InferEntangled(acc, kv["hwEnv32"], kv["behav64"]);
                    if (er.ok) {
                        entangleCls = er.clsName;
                        if (er.band == "ENTANGLEMENT_FORGERY_SPIKE" && er.prob >= 0.78) {
                            entangleForgeryAlert = true;
                            addSpoofReason("ENTANGLEMENT_FORGERY:" + er.clsName + "(" + er.topPairs + ")");
                            std::cout << "[SERVER] [ENTANGLED-10.0] [!] CLIP CROSS-MODAL FORGERY acc=" << acc
                                      << " cls=" << er.clsName << " p=" << std::fixed << std::setprecision(4) << er.prob
                                      << " " << er.topPairs << " (" << std::setprecision(2) << er.latencyMs << "ms)\n";
                            std::cout.flush();
                        }
                    }
                }

                if (mlSidecarPort > 0 && !kv["behav64"].empty()) {
                    auto hp = mlSidecar.InferHumanPassport(acc, liveHMat, kv["behav64"]);
                    std::array<float, 128> rawEmb{};
                    if (hp.ok && ParseEmb128Csv(hp.topPairs, rawEmb)) {
                        rawEmbForFed = rawEmb;
                        hasRawEmbForFed = true;
                        liveKappa = (hp.oodEnergy > 0.1) ? hp.oodEnergy : (liveHMat * 24.0);
                        // Apply Cancelable Orthogonal BioHash Q_tenant (exact cosine preservation, cross-tenant unlinkable!)
                        auto liveEmb = kry::ApplyCancelableBioHash128(rawEmb, tenantBioHashSecret);

                        // Anti-Spoofing 10.0 Pillar 4: Blinded Federated Cross-Studio Ban Oracle (Confirmed Bans ONLY!)
                        if (!federatedOraclePath.empty() && !directAccountBanned && !bestFuzzy.linked) {
                            auto fhit = kry::QueryFederatedBanOracle(federatedOraclePath, rawEmb, liveKappa);
                            if (fhit.matched) {
                                federatedPriorHit = true;
                                federatedTokenHit = fhit.fedToken;
                                st.quarantinedTier2 = true;
                                st.adaptiveHoneypot = true;
                                st.sprtLlr = (std::min)(12.0, st.sprtLlr + 3.5);
                                std::cout << "[SERVER] [FEDERATED-ORACLE-10.0] [!] CROSS-STUDIO BLIND BAN MATCH acc=" << acc
                                          << " fedToken=" << fhit.fedToken << " cos=" << std::fixed << std::setprecision(3) << fhit.bestCos
                                          << " originCat=" << fhit.banCat << " -> FEDERATED_PRIOR_SHADOW_WATCH (NO AUTO-BAN!)\n";
                                std::cout.flush();
                            }
                        }

                        if (hp.prob >= 0.85) {
                            humanBotGate = true;
                            addSpoofReason("BOT_SYNTHETIC_KINEMATICS_OPERATOR(p=" + std::to_string(hp.prob).substr(0, 5) + ")");
                            std::cout << "[SERVER] [DUAL-PASSPORT-8.0] acc=" << acc
                                      << " BOT_SYNTHETIC_KINEMATICS p_bot=" << std::fixed << std::setprecision(4) << hp.prob
                                      << " (" << std::setprecision(2) << hp.latencyMs << "ms)\n";
                            std::cout.flush();
                        }

                        // Self-Kinematic Bifurcation: compares player's ambient window vs combat window LIVE!
                        if (!humanBotGate && !kv["combat64"].empty() && kv["combat64"] != kv["behav64"]) {
                            auto sb = mlSidecar.InferSelfBifurcation(acc, kv["behav64"], kv["combat64"]);
                            if (sb.ok && sb.band == "MID_MATCH_SELF_BIFURCATION") {
                                selfBifurcationAlert = true;
                                st.quarantinedTier2 = true;
                                st.adaptiveHoneypot = true;
                                st.sprtLlr = (std::min)(12.0, st.sprtLlr + 4.5);
                                std::cout << "[SERVER] [JOINT-FABRIC-9.0] [!] MID_MATCH_SELF_BIFURCATION acc=" << acc
                                          << " " << sb.topPairs << " minKappa=" << std::fixed << std::setprecision(1) << sb.oodEnergy
                                          << " (AIMBOT TOGGLE OR LIVE MOUSE HANDOVER -> QUARANTINE+HONEYPOT!)\n";
                                std::cout.flush();
                            }
                        }

                        int ownerIdx = -1, bestIdx = -1, bestBannedIdx = -1;
                        double ownerCos = 0.0, bestCos = -1.0, bestBannedCos = -1.0;
                        for (size_t hi = 0; hi < humanDb.size(); ++hi) {
                            if (!humanDb[hi].hasEmb) continue;
                            double c = CosineSim128(liveEmb, humanDb[hi].emb);
                            if (c > bestCos) { bestCos = c; bestIdx = static_cast<int>(hi); }
                            if (humanDb[hi].everBanned && c > bestBannedCos) {
                                bestBannedCos = c; bestBannedIdx = static_cast<int>(hi);
                            }
                            if (std::find(humanDb[hi].linkedAccounts.begin(), humanDb[hi].linkedAccounts.end(), acc) != humanDb[hi].linkedAccounts.end()) {
                                ownerIdx = static_cast<int>(hi);
                                ownerCos = c;
                            }
                        }
                        bestHumanCosOut = bestCos;
                        bool highCertainty = (liveKappa >= 7.0 && liveHMat >= 0.55);

                        // 1) KRYH-Chronos 3-Timescale Check + Account Boosting / Takeover!
                        if (!humanBotGate && ownerIdx >= 0 && humanDb[ownerIdx].kappa >= 7.0 && highCertainty) {
                            auto chRes = kry::EvaluateChronos3Timescale(humanDb[ownerIdx].emb, humanDb[ownerIdx].zRecent, liveEmb, liveKappa);
                            chronosVerdict = chRes.verdict;
                            bool samePcAsOwner = (std::find(humanDb[ownerIdx].linkedDossiers.begin(),
                                                            humanDb[ownerIdx].linkedDossiers.end(),
                                                            curDossierId) != humanDb[ownerIdx].linkedDossiers.end());
                            if (!samePcAsOwner) {
                                for (const auto& prevRec : db) {
                                    if (prevRec.accountId != acc) continue;
                                    if ((!rec.tpmEkHash.empty() && rec.tpmEkHash != "none" && prevRec.tpmEkHash == rec.tpmEkHash) ||
                                        (!rec.osSid.empty() && rec.osSid != "none" && prevRec.osSid == rec.osSid)) {
                                        samePcAsOwner = true;
                                        break;
                                    }
                                }
                            }
                            if (chRes.rageToggle && samePcAsOwner) {
                                chronosRageToggle = true;
                                st.quarantinedTier2 = true;
                                st.adaptiveHoneypot = true;
                                st.sprtLlr = (std::min)(12.0, st.sprtLlr + 4.5);
                                PushUniqueStr(humanDb[ownerIdx].flags, "CHRONOS_RAGE_TOGGLE:" + acc);
                                std::cout << "[SERVER] [CHRONOS-10.0] [!] RAGE_TOGGLE_OR_SEAT_SWAP acc=" << acc
                                          << " cosCore=" << std::fixed << std::setprecision(3) << chRes.cosCore
                                          << " cosRecent=" << chRes.cosRecent << " kappa=" << std::setprecision(1) << liveKappa
                                          << " -> QUARANTINE+HONEYPOT!\n";
                                std::cout.flush();
                            } else if (ownerCos <= 0.42) {
                                humanBoostingAlert = true;
                                st.quarantinedTier2 = true;
                                st.adaptiveHoneypot = true;
                                st.sprtLlr = (std::min)(12.0, st.sprtLlr + 3.5);
                                PushUniqueStr(humanDb[ownerIdx].flags, "ACCOUNT_BOOSTING_OR_TAKEOVER:" + acc);
                                std::cout << "[SERVER] [DUAL-PASSPORT-8.0] [!] ACCOUNT_BOOSTING_OR_TAKEOVER acc=" << acc
                                          << " owner=" << humanDb[ownerIdx].humanId << " cos=" << std::fixed << std::setprecision(3)
                                          << ownerCos << " kappa=" << std::setprecision(1) << liveKappa
                                          << " (DIFFERENT HUMAN DETECTED -> QUARANTINE+HONEYPOT, NO INSTANT BAN!)\n";
                                std::cout.flush();
                            } else if (chRes.legitGrowth) {
                                std::cout << "[SERVER] [CHRONOS-10.0] [OK] LEGIT_SKILL_GROWTH acc=" << acc
                                          << " cosCore=" << std::fixed << std::setprecision(3) << chRes.cosCore
                                          << " cosRecent=" << chRes.cosRecent << " (0% FP)\n";
                                std::cout.flush();
                            }
                        }

                        // 2) Banned Human bought a brand-new PC (different KRYM, SAME banned KRYH!)
                        if (!humanBotGate && !humanBoostingAlert && !directAccountBanned && !bestFuzzy.linked &&
                            bestBannedIdx >= 0 && bestBannedCos >= 0.78 && highCertainty) {
                            humanBannedReturn = true;
                            activeHumanIdx = bestBannedIdx;
                            activeHumanId = humanDb[bestBannedIdx].humanId;
                            st.quarantinedTier2 = true;
                            st.adaptiveHoneypot = true;
                            st.sprtLlr = (std::min)(12.0, st.sprtLlr + 4.0);
                            PushUniqueStr(humanDb[bestBannedIdx].linkedAccounts, acc);
                            PushUniqueStr(humanDb[bestBannedIdx].linkedDossiers, curDossierId);
                            PushUniqueStr(humanDb[bestBannedIdx].flags, "BANNED_HUMAN_NEW_PC:" + acc);
                            std::cout << "[SERVER] [DUAL-PASSPORT-8.0] [!] NEW_PC_BANNED_HUMAN acc=" << acc
                                      << " matched=" << activeHumanId << " cos=" << std::fixed << std::setprecision(3)
                                      << bestBannedCos << " kappa=" << std::setprecision(1) << liveKappa
                                      << " -> HUMAN_PASSPORT_SHADOW_WATCH (NO FALSE BAN!)\n";
                            std::cout.flush();
                        }

                        // 3) Match or Mint KRYH (Anti-Smurf + Sibling Zero-FP + Multi-Account Operator Farm!)
                        if (activeHumanIdx < 0) {
                            if (!humanBoostingAlert && bestIdx >= 0 && bestCos >= 0.78 && highCertainty && humanDb[bestIdx].kappa >= 7.0) {
                                activeHumanIdx = bestIdx;
                                auto& hh = humanDb[bestIdx];
                                activeHumanId = hh.humanId;
                                bool isNewAccountForHuman =
                                    (std::find(hh.linkedAccounts.begin(), hh.linkedAccounts.end(), acc) == hh.linkedAccounts.end());
                                if (isNewAccountForHuman && !hh.linkedAccounts.empty()) {
                                    humanSmurfLinked = true;
                                    smurfMainAcc = hh.linkedAccounts[0];
                                    PushUniqueStr(hh.flags, "SMURF_LINKED:" + acc + "->MAIN:" + smurfMainAcc);
                                }
                                PushUniqueStr(hh.linkedAccounts, acc);
                                PushUniqueStr(hh.linkedDossiers, curDossierId);
                                hh.sessionsCount++;
                                hh.lastSeen = rec.seenEpoch;
                                hh.maturity = (std::max)(hh.maturity, liveHMat);
                                hh.kappa = (std::max)(hh.kappa, liveKappa);
                                hh.botProb = hp.prob;
                                kry::UpdateChronosMemories(hh.emb, hh.zRecent, liveEmb);
                                farmClusterSize = static_cast<int>(hh.linkedAccounts.size());
                                if (farmClusterSize >= 3) {
                                    humanFarmCluster = true;
                                    st.quarantinedTier2 = true;
                                    st.adaptiveHoneypot = true;
                                    PushUniqueStr(hh.flags, "OPERATOR_FARM_CLUSTER:" + std::to_string(farmClusterSize));
                                }
                                std::cout << "[SERVER] [DUAL-PASSPORT-8.0] acc=" << acc << " -> " << activeHumanId
                                          << " cos=" << std::fixed << std::setprecision(3) << bestCos
                                          << " kappa=" << std::setprecision(1) << liveKappa
                                          << (humanSmurfLinked ? (" SMURF_MAIN=" + smurfMainAcc + " [ROUTE_TO_MAIN_MMR_POOL]") : "")
                                          << (humanFarmCluster ? (" OPERATOR_FARM_CLUSTER(size=" + std::to_string(farmClusterSize) + ")") : "")
                                          << "\n";
                                std::cout.flush();
                            } else {
                                HumanPassportRecord nh;
                                nh.humanId = "KRYH-" + kry::Sha256HexStr(acc + "|" + tenantBioHashSecret + "|" + std::to_string(rec.seenEpoch)).substr(0, 14);
                                nh.emb = liveEmb;
                                nh.zRecent = liveEmb;
                                nh.hasEmb = true;
                                nh.maturity = liveHMat;
                                nh.kappa = liveKappa;
                                nh.botProb = hp.prob;
                                nh.sessionsCount = 1;
                                nh.firstSeen = rec.seenEpoch;
                                nh.lastSeen = rec.seenEpoch;
                                PushUniqueStr(nh.linkedAccounts, acc);
                                PushUniqueStr(nh.linkedDossiers, curDossierId);
                                if (!highCertainty) PushUniqueStr(nh.flags, "LOW_KAPPA_PROVISIONAL_ZERO_FP");
                                activeHumanId = nh.humanId;
                                activeHumanIdx = static_cast<int>(humanDb.size());
                                humanDb.push_back(std::move(nh));
                                std::cout << "[SERVER] [DUAL-PASSPORT-8.0] Minted new " << activeHumanId
                                          << " for acc=" << acc << " (bestCos=" << std::fixed << std::setprecision(3)
                                          << bestCos << ", kappa=" << std::setprecision(1) << liveKappa
                                          << (!highCertainty ? ", ZERO_FP_LEARNER_DAMPED" : "") << ")\n";
                                std::cout.flush();
                            }
                        }
                        rec.humanId = activeHumanId;
                        st.lastHw.humanId = activeHumanId;

                        // 4) KRYM Hardware Evolution Engine (LEGIT_HARDWARE_UPGRADE vs IMPOSSIBLE_HARDWARE_TELEPORT!)
                        for (const auto& prevRec : db) {
                            if (prevRec.accountId != acc || prevRec.status == "BANNED") continue;
                            kry::HardwareLineageSnapshot sPrev{ prevRec.tpmEkHash, prevRec.sysUuidHash, prevRec.diskHash, prevRec.permMacHash, prevRec.gpuHash, prevRec.pcieTopoHash, prevRec.siliconPufHash, prevRec.dramHash, prevRec.osSid };
                            kry::HardwareLineageSnapshot sLive{ rec.tpmEkHash, rec.sysUuidHash, rec.diskHash, rec.permMacHash, rec.gpuHash, rec.pcieTopoHash, rec.siliconPufHash, rec.dramHash, rec.osSid };
                            bool sameHum = (ownerIdx >= 0 && ownerCos >= 0.78);
                            auto evo = kry::EvaluateHardwareEvolution(sPrev, sLive, sameHum);
                            hwEvolutionCls = evo.classification;
                            if (evo.spooferTeleport) {
                                addSpoofReason("IMPOSSIBLE_HARDWARE_TELEPORT:" + evo.summary);
                                std::cout << "[SERVER] [JOINT-FABRIC-9.0] [!] IMPOSSIBLE_HARDWARE_TELEPORT acc=" << acc
                                          << " " << evo.summary << "\n";
                                std::cout.flush();
                            } else if (evo.classification == "LEGIT_HARDWARE_UPGRADE") {
                                std::cout << "[SERVER] [JOINT-FABRIC-9.0] [OK] LEGIT_HARDWARE_UPGRADE acc=" << acc
                                          << " " << evo.summary << " (0% FP)\n";
                                std::cout.flush();
                            }
                            break;
                        }

                        // 5) 5-Node Heterogeneous Bipartite Risk Diffusion (Account <-> KRYM <-> KRYH <-> Router <-> Device)
                        bool isCleanSiblingOnSamePc = (!humanBannedReturn && !humanBoostingAlert && !humanSmurfLinked &&
                                                       bestHumanCosOut >= 0.0 && bestHumanCosOut < 0.45 && bestFuzzy.score == 0);
                        kry::HeteroGraphInput hgi;
                        hgi.sameBannedHumanKryh   = humanBannedReturn;
                        hgi.humanMatchCos         = bestHumanCosOut;
                        hgi.humanKappa            = liveKappa;
                        hgi.sameBannedRouter      = false; // evaluated below if needed
                        hgi.taintedDeviceCount    = devAudit.taintedTotal;
                        hgi.totalDeviceCount      = 21;
                        hgi.humanFarmAccountCount = farmClusterSize;
                        hgi.distinctCleanSibling  = isCleanSiblingOnSamePc;
                        auto hdiff = kry::ComputeHetero5NodeRiskDiffusion(hgi);
                        if (hdiff.triggerShadow) {
                            st.quarantinedTier2 = true;
                            st.adaptiveHoneypot = true;
                            std::cout << "[SERVER] [HETERO-5NODE-GRAPH-9.0] acc=" << acc
                                      << " risk=" << std::fixed << std::setprecision(3) << hdiff.diffusedRisk
                                      << " paths=" << hdiff.activePaths << "\n";
                            std::cout.flush();
                        }
                    }
                }

                // Populate 72-feature vector (42 Ring-3 + 18 Ring-0 + 12 User-First 3.0 Foundation+OOD channels)
                bool usbGeoWeak = (bestFuzzy.matchedTags.find("USB_PORT_GEO") != std::string::npos);
                bool underVpnWeak = (bestFuzzy.matchedTags.find("UNDER_VPN_LAN") != std::string::npos);
                double ppmVal = kv["ppmDrift"].empty() ? 0.0 : std::fabs(std::stod(kv["ppmDrift"]));
                double audPpmVal = kv["audPpm"].empty() ? 0.0 : std::fabs(std::stod(kv["audPpm"]));
                double vbPpmVal  = kv["vbPpm"].empty() ? 0.0 : std::fabs(std::stod(kv["vbPpm"]));
                st.subnetBans = subnetBans;
                st.aimHighStreak = 0;
                st.baseFeat72.fill(0.0f);
                st.baseFeat72[0]  = rec.ekCertPinned ? 1.0f : 0.0f;
                st.baseFeat72[1]  = (rec.tpmResetCount > 0) ? 1.0f : 0.0f;
                st.baseFeat72[2]  = (!kv["wmiDisk"].empty() && kv["wmiDisk"] != "none" && kv["disk"] != kv["wmiDisk"]) ? 1.0f : 0.0f;
                st.baseFeat72[3]  = (!kv["wmiUuid"].empty() && kv["wmiUuid"] != "none" && kv["uuid"] != kv["wmiUuid"]) ? 1.0f : 0.0f;
                st.baseFeat72[4]  = (!kv["currMac"].empty() && kv["currMac"] != "none" && kv["mac"] != "none" && kv["currMac"] != kv["mac"]) ? 1.0f : 0.0f;
                st.baseFeat72[5]  = (kv["laaMac"] == "1") ? 1.0f : 0.0f;
                st.baseFeat72[6]  = 0.0f;
                st.baseFeat72[7]  = (kv["acpiConf"] == "1" || kv["sysInfoSplit"] == "1") ? 1.0f : 0.0f;
                st.baseFeat72[8]  = (kv["mountSplit"] == "1") ? 1.0f : 0.0f;
                st.baseFeat72[9]  = (kv["lowEntUuid"] == "1") ? 1.0f : 0.0f;
                st.baseFeat72[10] = st.cleanerLeak ? 0.7f : 0.0f;
                st.baseFeat72[11] = (st.legacyDrvCount > 0 || (!kv["kernelTrace"].empty() && std::stoi(kv["kernelTrace"]) > 0)) ? 0.85f : 0.0f;
                st.baseFeat72[12] = (std::min)(1.0f, static_cast<float>(kv["tracerFound"].empty() ? 0 : std::stoi(kv["tracerFound"])) / 9.0f);
                st.baseFeat72[13] = (std::min)(1.0f, static_cast<float>(bestFuzzy.strongMatches) / 10.0f);
                st.baseFeat72[14] = (std::min)(1.0f, static_cast<float>(bestFuzzy.score) / 100.0f);
                st.baseFeat72[15] = (spoofReason.find("SPOOF_CHAMELEON_DRIFT") != std::string::npos) ? 1.0f : 0.0f;
                st.baseFeat72[20] = 0.004f;
                st.baseFeat72[21] = 0.06f;
                st.baseFeat72[22] = 0.90f;
                st.baseFeat72[24] = st.vpnActive ? 1.0f : 0.0f;
                st.baseFeat72[28] = st.ntSplit ? 1.0f : 0.0f;
                st.baseFeat72[29] = st.hiveAnom ? 0.65f : 0.0f;
                st.baseFeat72[30] = (rec.tpmResetCount > 0) ? 1.0f : 0.0f;
                st.baseFeat72[31] = usbGeoWeak ? 1.0f : 0.0f;
                st.baseFeat72[32] = 0.05f;
                st.baseFeat72[33] = underVpnWeak ? 1.0f : 0.0f;
                st.baseFeat72[39] = static_cast<float>((std::min)(1.0, ppmVal / 5000.0));
                st.baseFeat72[40] = (linkedVia2Hop || linkedVia3Hop) ? 1.0f : 0.0f;
                st.baseFeat72[53] = 0.05f;
                // User-First 3.0 base channels (60..71)
                st.baseFeat72[65] = static_cast<float>((std::min)(1.0, audPpmVal / 5000.0));
                st.baseFeat72[66] = static_cast<float>((std::min)(1.0, vbPpmVal / 5000.0));
                st.baseFeat72[67] = (kv["winsatConf"] == "1") ? 1.0f : 0.0f;
                st.baseFeat72[68] = (kv["setupApiWiped"] == "1") ? 1.0f : 0.0f;
                st.baseFeat72[69] = linkedVia3Hop ? 1.0f : 0.0f;
                if (mlSidecarPort > 0) {
                    auto initNn = mlSidecar.Infer(acc, true, st.baseFeat72);
                    if (initNn.ok) {
                        std::cout << "[SERVER] [FOUNDATION-V6-24M] Boot prime acc=" << acc
                                  << " -> p=" << std::fixed << std::setprecision(4) << initNn.prob
                                  << " ood=" << std::setprecision(3) << initNn.oodEnergy
                                  << " cls=" << initNn.clsName << " (" << initNn.band
                                  << ", " << std::setprecision(2) << initNn.latencyMs << "ms)\n";
                        std::cout.flush();
                    }
                }

                // Anti-Spoofing 6.5 Scorched-OS Check: catches Tier-0 spoofers on an un-reinstalled banned Windows OS!
                OsResidualMatch bestOsMatch;
                std::string osLinkedAcc;
                if (!directAccountBanned) {
                    for (const auto& b : db) {
                        if (b.status != "BANNED" || b.accountId == acc) continue;
                        auto om = ComputeOsInstallResidualMatch(rec, b);
                        if (om.score > bestOsMatch.score) {
                            bestOsMatch = om;
                            osLinkedAcc = b.accountId;
                        }
                    }
                }
                bool isGuestVmClient = (kv["guestVm"] == "1");
                std::string guestVmType = kv["vmType"].empty() ? "VIRTUAL_MACHINE" : kv["vmType"];
                std::string guestVmConf = kv["vmConf"].empty() ? "85" : kv["vmConf"];
                std::string guestVmEvid = kv["vmEvid"].empty() ? "VM_DETECTED" : kv["vmEvid"];
                bool isCloudPcClient = (kv["cloudPc"] == "1");
                std::string cloudPcType = kv["cloudType"].empty() ? "CLOUD_PC" : kv["cloudType"];
                std::string cloudPcConf = kv["cloudConf"].empty() ? "90" : kv["cloudConf"];
                std::string cloudPcEvid = kv["cloudEvid"].empty() ? "CLOUD_REMOTE" : kv["cloudEvid"];
                int dmaRiskV7 = kv["dmaRisk"].empty() ? 0 : std::stoi(kv["dmaRisk"]);
                std::string dmaEvidV7 = kv["dmaEvid"].empty() ? "NONE" : kv["dmaEvid"];
                int memTripV75 = kv["memTrip"].empty() ? 0 : std::stoi(kv["memTrip"]);
                bool busSnoopV75 = (kv["busSnoop"] == "1");
                std::string busJitterV75 = kv["busJitter"].empty() ? "1.00" : kv["busJitter"];
                bool vpnSplitV75 = (kv["vpnSplit"] == "1");
                std::string tunMtuV75 = kv["tunMtu"].empty() ? "1500" : kv["tunMtu"];
                // Check under-VPN physical router silicon echo against banned records (NEVER auto-bans alone! Shadow Watch + SPRT!)
                bool routerUnderlayEcho = false;
                std::string routerEchoAcc;
                if (!directAccountBanned && !rec.routerSil.empty() && rec.routerSil != "none") {
                    for (const auto& b : db) {
                        if (b.status == "BANNED" && b.accountId != acc && b.routerSil == rec.routerSil) {
                            routerUnderlayEcho = true;
                            routerEchoAcc = b.accountId;
                            break;
                        }
                    }
                }
                if (routerUnderlayEcho) {
                    st.quarantinedTier2 = true;
                    st.adaptiveHoneypot = true;
                    st.sprtLlr = (std::min)(12.0, st.sprtLlr + (vpnSplitV75 ? 3.5 : 2.0));
                    std::cout << "[SERVER] [NET-PHYSICS-7.5] acc=" << acc << " under-VPN/LAN RouterSilicon matches banned="
                              << routerEchoAcc << " (vpnSplit=" << (vpnSplitV75 ? 1 : 0) << ", tunMtu=" << tunMtuV75
                              << ") -> VPN_ROUTER_UNDERLAY_SHADOW_WATCH (NO FALSE BAN!)\n";
                    std::cout.flush();
                }
                if (busSnoopV75) {
                    st.quarantinedTier2 = true;
                    st.adaptiveHoneypot = true;
                    st.sprtLlr = (std::min)(12.0, st.sprtLlr + 3.0);
                    std::cout << "[SERVER] [QUANTUM-BUS-7.5] acc=" << acc << " sustained CLFLUSH/PCIe bus contention (jitter="
                              << busJitterV75 << "x) -> DMA_BUS_SNOOP_SHADOW_WATCH (NO FALSE BAN!)\n";
                    std::cout.flush();
                }

                std::string tracerTok   = kv["tracerTok"];
                int tracerFound         = kv["tracerFound"].empty() ? 0 : std::stoi(kv["tracerFound"]);
                int tracerHealed        = kv["tracerHealed"].empty() ? 0 : std::stoi(kv["tracerHealed"]);
                std::string tracerOriginAcc;
                bool tracerMatched = VerifySignedBanTracer(tracerTok, privacySalt, tracerOriginAcc);

                if (!tpmSigVerified || !tpmQuoteOk) {
                    std::cout << "[SERVER] [!!!] TPM_ATTEST_OR_QUOTE_INVALID account=" << acc << "\n";
                    std::cout.flush();
                    SendLine(cli, "VERDICT BAN TIER-3 reason=TPM_ECDSA_OR_PCR_QUOTE_INVALID");
                } else if (!activePhysOk) {
                    rec.status = "BANNED";
                    rec.banReason = "ACTIVE_SILICON_CHALLENGE_REPLAY_OR_EMU";
                    UpsertRecord(db, rec);
                    SaveDb(dbPath, db);
                    std::string trIssue = MakeSignedBanTracer(acc, privacySalt);
                    std::cout << "[SERVER] [!!!] ACTIVE SILICON CHALLENGE FAILED (CACHED/REPLAYED PROFILE!) account=" << acc << "\n";
                    std::cout.flush();
                    SendLine(cli, "VERDICT BAN TIER-3 reason=ACTIVE_SILICON_CHALLENGE_REPLAY_OR_EMU tracerIssue=" + trIssue);
                } else if (reflexCryptoFailed) {
                    rec.status = "BANNED";
                    rec.banReason = "ACTIVE_REFLEX_REPLAY_OR_SEED_FORGERY";
                    UpsertRecord(db, rec);
                    SaveDb(dbPath, db);
                    std::string trIssue = MakeSignedBanTracer(acc, privacySalt);
                    SendLine(cli, "VERDICT BAN TIER-3 reason=ACTIVE_REFLEX_REPLAY_OR_SEED_FORGERY tracerIssue=" + trIssue);
                } else if (!initChainOk) {
                    SendLine(cli, "VERDICT BAN TIER-3 reason=TELEMETRY_HASHCHAIN_INIT_TAMPER");
                } else if (memTripV75 > 0) {
                    // Deterministic proof: untouched private MEM_COMMIT decoy pages were faulted into RAM by external reader!
                    rec.status = "BANNED";
                    rec.banReason = "EXTERNAL_MEMORY_TRIPWIRE_HIT(pages=" + std::to_string(memTripV75) + "/4)";
                    UpsertRecord(db, rec);
                    SaveDb(dbPath, db);
                    std::string trIssue = MakeSignedBanTracer(acc, privacySalt);
                    std::cout << "[SERVER] [!!!] EXTERNAL MEMORY TRIPWIRE HIT account=" << acc
                              << " untouchedDecoyPagesFaulted=" << memTripV75 << "/4\n";
                    std::cout.flush();
                    SendLine(cli, "VERDICT BAN TIER-3 reason=" + rec.banReason + " tracerIssue=" + trIssue);
                } else if (!proofVerified) {
                    rec.status = "BANNED";
                    rec.banReason = "VM_PROOF_MISMATCH_FORGERY_OR_TAMPER";
                    UpsertRecord(db, rec);
                    SaveDb(dbPath, db);
                    std::string trIssue = MakeSignedBanTracer(acc, privacySalt);
                    std::cout << "[SERVER] [!!!] VM PROOF FORGERY / TAMPER account=" << acc
                              << " got=" << vmProof.substr(0, 12) << " exp=" << expectedCleanProof.substr(0, 12) << "\n";
                    std::cout.flush();
                    SendLine(cli, "VERDICT BAN TIER-3 reason=VM_PROOF_MISMATCH_FORGERY_OR_TAMPER tracerIssue=" + trIssue);
                } else if (tracerMatched) {
                    rec.status = "BANNED";
                    rec.banReason = "POST_BAN_TRACER_RESIDUAL_EVASION(origin=" + tracerOriginAcc +
                                    ",found=" + std::to_string(tracerFound) +
                                    ",healed=" + std::to_string(tracerHealed) + ")";
                    UpsertRecord(db, rec);
                    SaveDb(dbPath, db);
                    std::string reissue = MakeSignedBanTracer(tracerOriginAcc, privacySalt);
                    std::cout << "[SERVER] [!!!] POST-BAN TRACER EVASION account=" << acc
                              << " originBan=" << tracerOriginAcc << " survivingChannels=" << tracerFound
                              << "/14 healed=" << tracerHealed << " fuzzyHw=" << bestFuzzy.score << "/100\n";
                    std::cout.flush();
                    SendLine(cli, "VERDICT BAN TIER-3 reason=" + rec.banReason + " tracerIssue=" + reissue);
                } else if (directAccountBanned || bestFuzzy.linked) {
                    std::string bReason = "FUZZY_STRONG_ANCHOR_" + std::to_string(bestFuzzy.score) + "pct_OF_" + linkedAcc;
                    if (silentWaveMode && !directAccountBanned) {
                        rec.status = "WATCH_BAN_WAVE";
                        rec.banReason = bReason;
                        UpsertRecord(db, rec);
                        SaveDb(dbPath, db);
                        std::cout << "[SERVER] [SHADOW-WAVE] Queued silent ban wave for account=" << acc
                                  << " (Fuzzy=" << bestFuzzy.score << "/100 linked=" << linkedAcc
                                  << ") -> letting play while auditing!\n";
                        std::cout.flush();
                        SendLine(cli, "VERDICT ALLOW SHADOW_WAVE_WATCH reason=ECDH_TPM_PROOF_VERIFIED trust=60");
                    } else {
                        int cascaded = CascadeBanAndResetCooldown(db, devLedger, dbPath, devLedgerPath, rec, linkedAcc, bReason, cooldownDays);
                        std::string trIssue = MakeSignedBanTracer(linkedAcc, privacySalt);
                        std::cout << "[SERVER] [!!!] CASCADE HARDWARE RE-ID BAN account=" << acc
                                  << " linkedTo=" << linkedAcc << " score=" << bestFuzzy.score
                                  << "/100 strong=" << bestFuzzy.strongMatches << " anchors=" << bestFuzzy.matchedTags
                                  << " | CascadedCluster=" << cascaded << " [COOLDOWN_RESET_DAY0+DEVICE_LEDGER_TAINTED]\n";
                        std::cout.flush();
                        SendLine(cli, "VERDICT BAN TIER-3 reason=CASCADE_REID_BAN(" + std::to_string(bestFuzzy.score) +
                                      "/100,linked=" + linkedAcc + ",cascaded=" + std::to_string(cascaded) +
                                      ",tags=" + bestFuzzy.matchedTags + ") tracerIssue=" + trIssue);
                    }
                } else if (bestOsMatch.linked) {
                    // Scorched-OS 6.5: Tier-0 spoofer masked 100% of HWIDs + wiped local tracers,
                    // BUT did NOT perform a full clean Windows reinstall!
                    std::string bReason = "TIER0_SPOOFER_OS_NOT_REINSTALLED(" + std::to_string(bestOsMatch.matches) +
                                          "/5_anchors=" + bestOsMatch.tags + ",origin=" + osLinkedAcc + ")";
                    int cascaded = CascadeBanAndResetCooldown(db, devLedger, dbPath, devLedgerPath, rec, osLinkedAcc, bReason, cooldownDays);
                    std::string trIssue = MakeSignedBanTracer(osLinkedAcc, privacySalt);
                    std::cout << "[SERVER] [!!!] SCORCHED-OS 6.5 RESIDUAL BAN account=" << acc
                              << " linkedBannedOS=" << osLinkedAcc << " osScore=" << bestOsMatch.score
                              << "/100 (" << bestOsMatch.matches << "/5: " << bestOsMatch.tags
                              << ") | HW_Fuzzy=" << bestFuzzy.score << "/100 | Cascaded=" << cascaded
                              << " [FORCES_FULL_WINDOWS_REINSTALL+COOLDOWN_RESET_DAY0]\n";
                    std::cout.flush();
                    SendLine(cli, "VERDICT BAN TIER-3 reason=CASCADE_OS_RESIDUAL_BAN(TIER0_SPOOFER_OS_NOT_REINSTALLED,linked=" +
                                  osLinkedAcc + ",anchors=" + bestOsMatch.tags + ",cascaded=" + std::to_string(cascaded) +
                                  ") tracerIssue=" + trIssue);
                } else if (isGuestVmClient) {
                    // Dedicated Guest VM Gate (NO BAN, explicit "Exit virtual machine" instead of "Disable spoofer"!)
                    rec.status = "GATE_EXIT_VM";
                    rec.banReason = "GUEST_VM_BLOCKED(" + guestVmType + ":" + guestVmEvid + ")";
                    UpsertRecord(db, rec);
                    SaveDb(dbPath, db);
                    std::cout << "[SERVER] [GATE-EXIT-VM] account=" << acc
                              << " (NO BAN: Guest VM detected) vmType=" << guestVmType
                              << " conf=" << guestVmConf << "/100 evidence=" << guestVmEvid << "\n";
                    std::cout.flush();
                    SendLine(cli, "VERDICT GATE_EXIT_VM TIER-2 vmType=" + guestVmType +
                                  " conf=" + guestVmConf + " action=EXIT_VM_NO_BAN evidence=" + guestVmEvid);
                } else if (isCloudPcClient) {
                    // Dedicated Cloud PC / RDP / Headless Stream Farm Gate (NO BAN!)
                    rec.status = "GATE_EXIT_CLOUD_PC";
                    rec.banReason = "CLOUD_PC_OR_REMOTE_BLOCKED(" + cloudPcType + ":" + cloudPcEvid + ")";
                    UpsertRecord(db, rec);
                    SaveDb(dbPath, db);
                    std::cout << "[SERVER] [GATE-EXIT-CLOUD-PC] account=" << acc
                              << " (NO BAN: Cloud PC / Remote session) cloudType=" << cloudPcType
                              << " conf=" << cloudPcConf << "/100 evidence=" << cloudPcEvid << "\n";
                    std::cout.flush();
                    SendLine(cli, "VERDICT GATE_EXIT_CLOUD_PC TIER-2 cloudType=" + cloudPcType +
                                  " conf=" + cloudPcConf + " action=EXIT_CLOUD_PC_NO_BAN evidence=" + cloudPcEvid);
                } else if (dmaRiskV7 >= 75) {
                    // Ring-3 Anti-DMA Hardware Gate (NO false ban on unlinked FPGA engineers -> unplug DMA card!)
                    rec.status = "GATE_REMEDIATE_DMA";
                    rec.banReason = "RING3_DMA_FPGA_HARDWARE_GATE(risk=" + std::to_string(dmaRiskV7) + "," + dmaEvidV7 + ")";
                    UpsertRecord(db, rec);
                    SaveDb(dbPath, db);
                    std::cout << "[SERVER] [GATE-DMA-NO-BAN] account=" << acc
                              << " (NO BAN: unlinked PCIe FPGA/DMA bridge) dmaRisk=" << dmaRiskV7
                              << "/100 evidence=" << dmaEvidV7 << " -> UNPLUG_DMA_FPGA_HARDWARE\n";
                    std::cout.flush();
                    SendLine(cli, "VERDICT GATE_REMEDIATE TIER-2 trust=20 low=PCIe_DMA_FPGA dmaRisk=" +
                                  std::to_string(dmaRiskV7) + " actions=UNPLUG_PCIE_DMA_FPGA_BRIDGE(" + dmaEvidV7 + ")");
                } else if (hvRisk >= 35) {
                    rec.status = "BANNED";
                    rec.banReason = "ROGUE_HYPERVISOR_RING_MINUS_1(" + hvVendor + ",ratio=" + hvRatio + "x,risk=" + std::to_string(hvRisk) + ")";
                    UpsertRecord(db, rec);
                    SaveDb(dbPath, db);
                    std::string trIssue = MakeSignedBanTracer(acc, privacySalt);
                    std::cout << "[SERVER] [!!!] ROGUE HYPERVISOR / RING -1 account=" << acc
                              << " vendor=" << hvVendor << " ratio=" << hvRatio << "x risk=" << hvRisk << "\n";
                    std::cout.flush();
                    SendLine(cli, "VERDICT BAN TIER-3 reason=" + rec.banReason + " tracerIssue=" + trIssue);
                } else if (serverDetectedSpoof || clientReportedSpoof || spooferDnaWaveHit) {
                    // Spoofing proven (or Spoofer DNA Wave matched!), BUT no link to any previous ban!
                    // Policy: Do NOT ban! Ask directly to disable spoofer & write full incident audit log for dispute review.
                    rec.status = "GATE_SPOOFER_WARNING";
                    std::string allReasons = spoofReason;
                    if (spooferDnaWaveHit) {
                        if (!allReasons.empty()) allReasons += "+";
                        allReasons += "SPOOFER_DNA_WAVE:" + spooferDnaTag;
                    }
                    if (clientReportedSpoof && clientSpoofWhy != "none") {
                        if (!allReasons.empty()) allReasons += "+";
                        allReasons += clientSpoofWhy;
                    }
                    if (allReasons.empty()) allReasons = "HW_SPOOF_ANOMALY";
                    rec.banReason = "DISABLE_SPOOFER_GATE(" + allReasons + ")";
                    UpsertRecord(db, rec);
                    SaveDb(dbPath, db);
                    int legacyDrv = kv["legacyDrv"].empty() ? 0 : std::stoi(kv["legacyDrv"]);
                    std::string incId = AppendSpoofIncidentLog(
                        incidentLogPath, privacySalt, "GATE_DISABLE_SPOOFER_NO_BAN", acc,
                        spoofReason, clientSpoofWhy, bestFuzzy.score, bestFuzzy.strongMatches,
                        bestFuzzy.matchedTags, legacyDrv, rec);
                    std::cout << "[SERVER] [GATE-DISABLE-SPOOFER] account=" << acc
                              << " (NO BAN: unlinked to prior bans, fuzzy=" << bestFuzzy.score
                              << "/100 strong=" << bestFuzzy.strongMatches << ") reasons=" << allReasons
                              << " incident=" << incId << " -> saved to " << incidentLogPath << "\n";
                    std::cout.flush();
                    SendLine(cli, "VERDICT GATE_DISABLE_SPOOFER TIER-2 incidentId=" + incId +
                                  " action=DISABLE_SPOOFER_NO_BAN fuzzy=" + std::to_string(bestFuzzy.score) +
                                  " reason=" + allReasons);
                } else {
                    int repTrust  = kv["trustScore"].empty() ? 100 : std::stoi(kv["trustScore"]);
                    int legacyDrv = kv["legacyDrv"].empty() ? 0 : std::stoi(kv["legacyDrv"]);
                    int shadyExe  = kv["shadyExe"].empty() ? 0 : std::stoi(kv["shadyExe"]);
                    int devMin    = kv["devTrust"].empty() ? 100 : std::stoi(kv["devTrust"]);
                    std::string lowCat = kv["lowCat"].empty() ? "ALL" : kv["lowCat"];
                    std::string remed  = kv["remed"].empty() ? "none" : kv["remed"];

                    if (subnetBans > 0) {
                        int netScore = (std::max)(15, 100 - subnetBans * 28);
                        int drag = srvPolicy.worstCategoryDragPct;
                        int adj = (netScore * drag + repTrust * (100 - drag)) / 100;
                        repTrust = (std::min)(repTrust, adj);
                        if (lowCat == "ALL") lowCat = "Network(/24_subnet)";
                    }

                    bool needsRemediation = (srvPolicy.requireCleanLegacyDrivers && legacyDrv > 0) ||
                                            (srvPolicy.requireNoRandomExeLoaders && shadyExe > 0) ||
                                            (devMin < srvPolicy.minDeviceTrustRequired);

                    rec.status = "CLEAN"; // Never ban without 100% proof!
                    UpsertRecord(db, rec);
                    SaveDb(dbPath, db);
                    st.liveTrustScore = repTrust;
                    st.trustTracker.Init(srvPolicy, repTrust, legacyDrv, st.bootLeaks, st.cleanerLeak, st.hiveAnom, subnetBans);

                    if (needsRemediation || repTrust < srvPolicy.minTrustGateRemediation) {
                        std::cout << "[SERVER] [GATE-NO-BAN] account=" << acc << " trust=" << repTrust
                                  << "/100 (low=" << lowCat << ") legacyDrv=" << legacyDrv
                                  << " shadyExe=" << shadyExe << " devMin=" << devMin
                                  << " subnetBans=" << subnetBans << " -> REMEDIATE: " << remed << "\n";
                        std::cout.flush();
                        SendLine(cli, "VERDICT GATE_REMEDIATE TIER-2 trust=" + std::to_string(repTrust) +
                                      " low=" + lowCat + " legacyDrv=" + std::to_string(legacyDrv) +
                                      " shadyExe=" + std::to_string(shadyExe) + " subnetBans=" + std::to_string(subnetBans) +
                                      " actions=" + remed);
                    } else if (repTrust < srvPolicy.minTrustQuarantine || subnetBans > 0 || st.bioEchoConfirmed || st.adaptiveHoneypot || routerUnderlayEcho || busSnoopV75 || humanBoostingAlert || humanBannedReturn || humanFarmCluster || selfBifurcationAlert || chronosRageToggle || federatedPriorHit || titanOodShadow) {
                        st.quarantinedTier2 = true;
                        std::string qReason = chronosRageToggle ? "CHRONOS_RAGE_TOGGLE_OR_SEAT_SWAP"
                                            : (selfBifurcationAlert ? "MID_MATCH_SELF_BIFURCATION"
                                            : (titanOodShadow ? titanOodTag
                                            : (federatedPriorHit ? ("FEDERATED_PRIOR_SHADOW_WATCH(" + federatedTokenHit + ")")
                                            : (humanBoostingAlert ? "ACCOUNT_BOOSTING_OR_TAKEOVER_ALERT"
                                            : (humanBannedReturn ? "HUMAN_PASSPORT_SHADOW_WATCH"
                                            : (humanFarmCluster ? "OPERATOR_FARM_SHADOW_WATCH"
                                            : (st.bioEchoConfirmed ? "BIO_HUMAN_SHADOW_WATCH"
                                            : (busSnoopV75 ? "DMA_BUS_SNOOP_SHADOW_WATCH"
                                            : (routerUnderlayEcho ? "VPN_ROUTER_UNDERLAY_SHADOW_WATCH" : "LOW_TRUST_QUARANTINE")))))))));
                        std::cout << "[SERVER] [QUARANTINE-NO-BAN] account=" << acc << " trust=" << repTrust
                                  << "/100 (low=" << lowCat << ", subnetBans=" << subnetBans
                                  << ", bioEcho=" << (st.bioEchoConfirmed ? 1 : 0)
                                  << ", busSnoop=" << (busSnoopV75 ? 1 : 0)
                                  << ", rtrEcho=" << (routerUnderlayEcho ? 1 : 0)
                                  << ", boost=" << (humanBoostingAlert ? 1 : 0)
                                  << ", banHum=" << (humanBannedReturn ? 1 : 0)
                                  << ", farm=" << (humanFarmCluster ? farmClusterSize : 0)
                                  << ", sprtLlr=" << std::fixed << std::setprecision(2) << st.sprtLlr
                                  << ") -> watchMode=1" << (st.adaptiveHoneypot ? " adaptiveHoney=1" : "") << "\n";
                        std::cout.flush();
                        SendLine(cli, "VERDICT ALLOW TIER-2_QUARANTINE reason=" + qReason +
                                      " watchMode=1 trust=" + std::to_string(repTrust) +
                                      " low=" + lowCat + " subnetBans=" + std::to_string(subnetBans) +
                                      " humanId=" + activeHumanId +
                                      " smurfLinked=" + std::string(humanSmurfLinked ? "1" : "0") +
                                      " mainAcc=" + smurfMainAcc +
                                      " hwEvo=" + hwEvolutionCls +
                                      " farmSize=" + std::to_string(farmClusterSize) +
                                      " adaptiveHoney=" + std::string(st.adaptiveHoneypot ? "1" : "0"));
                    } else {
                        std::cout << "[SERVER] [OK] ALLOW account=" << acc
                                  << " | Policy=" << kry::AggressivenessName(srvPolicy.level)
                                  << " | Trust=" << repTrust << "/100 | SubnetBans=" << subnetBans
                                  << " | ECDH+TPM_ECDSA+VM_Proof=VERIFIED | Fuzzy=" << bestFuzzy.score
                                  << "/100 (strong=" << bestFuzzy.strongMatches << ")"
                                  << " | HumanID=" << activeHumanId
                                  << (humanSmurfLinked ? (" [SMURF_OF:" + smurfMainAcc + " -> ROUTE_TO_MAIN_MMR_POOL]") : "") << "\n";
                        std::cout.flush();
                        SendLine(cli, "VERDICT ALLOW TIER-1 reason=ECDH_TPM_PROOF_VERIFIED trust=" +
                                      std::to_string(repTrust) + " fuzzy=" + std::to_string(bestFuzzy.score) +
                                      " strong=" + std::to_string(bestFuzzy.strongMatches) +
                                      " humanId=" + activeHumanId +
                                      " smurfLinked=" + std::string(humanSmurfLinked ? "1" : "0") +
                                      " mainAcc=" + smurfMainAcc +
                                      " hwEvo=" + hwEvolutionCls +
                                      " chronos=" + chronosVerdict +
                                      " entangle=" + entangleCls +
                                      " kappa=" + std::to_string(static_cast<int>(std::llround(liveKappa))) +
                                      (humanSmurfLinked ? " mmrAction=ROUTE_TO_MAIN_MMR_POOL" : " mmrAction=STANDARD"));
                    }
                }
                // Permanently archive compact Machine Dossier (KRYM) + Human Behavioral Passport (KRYH)
                // + Opt-in Blinded Federated Ban Token (CONFIRMED BANS ONLY - zero tracking of clean players!)
                if (activeHumanIdx >= 0 && activeHumanIdx < static_cast<int>(humanDb.size())) {
                    if (rec.status == "BANNED") {
                        humanDb[activeHumanIdx].everBanned = true;
                        PushUniqueStr(humanDb[activeHumanIdx].flags, "LINKED_BAN:" + acc);
                        if (!federatedOraclePath.empty() && hasRawEmbForFed) {
                            std::string fedTok;
                            if (kry::AppendFederatedBanThreat(federatedOraclePath, tenantBioHashSecret, rec.banReason, rawEmbForFed, fedTok)) {
                                PushUniqueStr(humanDb[activeHumanIdx].flags, "FEDERATED_EMITTED:" + fedTok);
                                std::cout << "[SERVER] [FEDERATED-ORACLE-10.0] Published blinded ban token " << fedTok
                                          << " (confirmed BAN only; clean players never leave Q_tenant!)\n";
                                std::cout.flush();
                            }
                        }
                    }
                    SaveHumanPassports(humanPath, humanDb);
                }
                AppendPermanentMachineDossier(dossierPath, rec, st.liveTrustScore, st.sprtLlr);

}

void HandleTelemetryCommand(ServerContext& srv, SOCKET cli, const std::string& line) {
    TelemetryEvalCtx ctx;
    if (!RunTelemetryStage1(srv, cli, line, ctx)) return;
    RunTelemetryStage2(srv, cli, ctx);
}

} // namespace kry_srv
