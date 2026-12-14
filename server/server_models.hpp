#pragma once
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <Windows.h>

#include "../core/kry_crypto.hpp"
#include "../core/tpm_raw_quote.hpp"
#include "../core/kry_vm_codec.hpp"
#include "../core/spoof_ml.hpp"
#include "../core/trust_engine.hpp"
#include "../core/kernel_bridge.hpp"
#include "../core/joint_fabric_v9.hpp"
#include "../core/entangled_v10.hpp"

#include <array>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace kry_srv {

struct HardwareRecord {
    std::string accountId;
    std::string status = "CLEAN";
    std::string banReason;
    uint64_t    seenEpoch = 0;
    std::string tpmEkHash;
    std::string tpmAttestPubHash;
    std::string sysUuidHash;
    std::string dimmHash;
    std::string cpuHash;
    std::string gpuHash;
    std::string diskHash;
    std::string permMacHash;
    std::string edidHash;
    std::string gatewayMacHash;
    std::string usbAudioHash;
    std::string ghostUsbHash = "none";
    std::string gpuSkewHash  = "none";
    std::string ddcVblankHash= "none";
    std::string nvmeGeomHash = "none";
    std::string cpuTopoHash  = "none";
    std::string roomRadioHash= "none";
    std::string usnLayoutHash= "none";
    std::string lanArpHash   = "none";
    std::string ipv6PrefixHash="none";
    std::string acpiHash     = "none";
    std::string dispTimingHash="none";
    std::string usbPortGeoHash="none";
    std::string underVpnLanHash="none";
    std::string pcr02FwHash  = "none";
    std::string gpuCurveHash = "none";
    std::string siliconPufHash = "none";
    std::string osBirthFossilHash = "none";
    // Anti-Spoofing 4.0 Deep Identity & Continuous Physics fields
    std::string pcieTopoHash      = "none";
    std::string acpiTableDirHash  = "none";
    std::string cpuMicroArchHash  = "none";
    std::string hidFleetHash      = "none";
    std::string audioHardwareHash = "none";
    std::string displayPhysHash   = "none";
    std::string volumeLayoutHash  = "none";
    std::string osLocaleFontHash  = "none";
    std::string devLedgerTokens   = "none";
    int         pcieCnt           = 0;
    uint32_t    acpiBytes         = 0;
    int         hidCnt            = 0;
    int         audCnt            = 0;
    uint64_t    ramMb             = 0;
    uint64_t    diskGb            = 0;
    double      gpuPpm            = 0.0;
    double      audPpm            = 0.0;
    double      vbPpm             = 0.0;
    double      smtNs             = 0.0;
    double      ccdNs             = 0.0;
    int         ekCertPinned = 0;
    uint64_t    smartHours   = 0;
    std::string pcr1Hash;
    uint32_t    tpmResetCount = 0;
    std::string graphHash;
    std::string subnetHash = "none";
    // Anti-Spoofing 5.0: DRAM/NVMe Physics v2 + Bio24 + Spoofer DNA Attribution
    std::string dramHash          = "none";
    std::string nvmeCurve         = "none";
    std::string bioVecStr         = "none";
    double      bioStab           = 0.85;
    std::string spooferDnaCls     = "CLEAN_NATIVE";
    double      spooferDnaProb    = 0.0;
    // Anti-Spoofing 6.0 Deep-Earth 11 Salted Anchors
    std::string deGpuVf   = "none";
    std::string deCpuHyb  = "none";
    std::string deAudJk   = "none";
    std::string deGfxCfg  = "none";
    std::string deMmDev   = "none";
    std::string deHome    = "none";
    std::string deUefi    = "none";
    std::string deCert    = "none";
    std::string dePwr     = "none";
    std::string deNtObj   = "none";
    std::string deDhcp    = "none";
    // Anti-Spoofing 6.5 Scorched-OS Immutable Birth Anchors (Forces Windows Reinstall vs Tier-0 Spoofers!)
    std::string osSid       = "none";
    std::string osDirBirth  = "none";
    std::string osGuidDeep  = "none";
    std::string osCbsWmi    = "none";
    std::string osProfBirth = "none";
    // Anti-Spoofing 7.5 Quantum Bus & Network Physics
    std::string routerSil   = "none";
    std::string ja4Trans    = "none";
    std::string busPhys     = "none";
    // Anti-Spoofing 8.0 Dual-Passport link (KRYM <-> KRYH)
    std::string humanId     = "none";
    // Anti-Spoofing 11.0 Silicon Abyss & OS Archaeology (14 Salted Bare-Metal & OS Anchors!)
    std::string v11GpuPuf   = "none";
    std::string v11CpuMcu   = "none";
    std::string v11CoreMtx  = "none";
    std::string v11SmbStr   = "none";
    std::string v11AcpiFw   = "none";
    std::string v11TpmCap   = "none";
    std::string v11DispCol  = "none";
    std::string v11BtRad    = "none";
    std::string v11PcieSub  = "none";
    std::string v11MultiDrv = "none";
    std::string v11Duid     = "none";
    std::string v11NetGrv   = "none";
    std::string v11DrvStr   = "none";
    std::string v11CbsSrv   = "none";
};

struct SessionState {
    std::string        accountId;
    std::string        remoteIp = "127.0.0.1";
    std::string        subnet24 = "127.0.0.0/24";
    std::string        subnetHash = "none";
    uint64_t           nonce = 0;
    std::string        nonceHex;
    uint64_t           physSeed = 0;
    uint64_t           reflexSeed = 0;
    std::string        expectedHashChain;
    double             sprtLlr = 0.0;
    bool               adaptiveHoneypot = false;
    bool               bioEchoConfirmed = false;
    std::string        sessionMacKey;
    uint32_t           expectedSeq = 1;
    uint32_t           pinnedSelfCrc = 0;
    uint32_t           pairedGamePid = 0;
    int                liveTrustScore = 100;
    bool               quarantinedTier2 = false;
    int                bestFuzzyScore = 0;
    bool               fuzzyLinked = false;
    std::string        linkedBanAcc;
    bool               bootLeaks = false;
    bool               cleanerLeak = false;
    bool               vpnActive = false;
    bool               hiveAnom = false;
    bool               ntSplit = false;
    int                subnetBans = 0;
    int                legacyDrvCount = 0;
    int                aimHighStreak = 0;
    std::array<float, 72> baseFeat72{};
    kry::SpoofMlScorer mlScorer;
    kry::RealtimeTrustTracker trustTracker;
    std::array<std::string, 6> saltedVectors{}; // 0=pcr1,1=gw,2=gpu,3=edid,4=disk,5=mac
    kry::VmCapsuleSpec activeVmSpec;
    HardwareRecord     lastHw;
};

struct ServerFuzzyVerdict {
    int  score = 0;
    int  strongMatches = 0;
    bool tpmMatched = false;
    bool linked = false;
    std::string matchedTags;
};

struct OsResidualMatch {
    int  score   = 0;
    int  matches = 0;
    bool linked  = false;
    std::string tags;
};

// Anti-Spoofing 6.5 Scorched-OS Engine:
// Detects an un-reinstalled banned Windows OS even when a Tier-0 UEFI/Bootkit spoofer masks

struct NeuralSidecarResult {
    bool        ok = false;
    double      prob = 0.0;
    double      oodEnergy = 0.0;
    std::string clsName = "UNKNOWN";
    std::string band = "ML_CLEAN_ALLOW";
    std::string topPairs = "none";
    double      latencyMs = 0.0;
};

struct DeviceLedgerEntry {
    std::string deviceKey;   // "CLASS:CODE_CAP:HASH12"
    std::string devClass;
    bool        codeCapable = false;
    int         trustScore = 100;
    int         banCount = 0;
    uint64_t    lastBanEpoch = 0;
    std::string originBanAcc;
};

struct DeviceLedgerAudit {
    int         taintedTotal = 0;
    int         taintedCodeCap = 0;
    int         minDeviceTrust = 100;
    std::string originBanAcc;
    std::string matchedClasses;
};

struct HumanPassportRecord {
    std::string humanId;
    std::array<float, 128> emb{};    // z_core (slow invariant neurological core, alpha=0.05)
    std::array<float, 128> zRecent{};// z_recent (medium adaptive habit layer, alpha=0.30)
    bool        hasEmb = false;
    double      maturity = 0.0;
    double      kappa = 20.0;        // v9.0 von Mises-Fisher concentration / certainty
    bool        bioHashProtected = true;
    double      botProb = 0.0;
    int         sessionsCount = 1;
    bool        everBanned = false;
    uint64_t    firstSeen = 0;
    uint64_t    lastSeen = 0;
    std::vector<std::string> linkedAccounts;
    std::vector<std::string> linkedDossiers;
    std::vector<std::string> flags;
};


std::map<std::string, std::string> ParseKv(const std::string& line);
bool RecvLine(SOCKET s, std::string& out);
void SendLine(SOCKET s, const std::string& msg);

struct MlSidecarClient {
    int    port = 0;
    SOCKET sock = INVALID_SOCKET;

    ~MlSidecarClient() { Close(); }

    void Close() {
        if (sock != INVALID_SOCKET) {
            closesocket(sock);
            sock = INVALID_SOCKET;
        }
    }

    bool EnsureConnected() {
        if (port <= 0) return false;
        if (sock != INVALID_SOCKET) return true;
        sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (sock == INVALID_SOCKET) return false;
        DWORD rcvTo = 1500;
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&rcvTo), sizeof(rcvTo));
        sockaddr_in sa{};
        sa.sin_family = AF_INET;
        sa.sin_port = htons(static_cast<u_short>(port));
        inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
        if (connect(sock, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) != 0) {
            Close();
            return false;
        }
        return true;
    }

    NeuralSidecarResult Infer(const std::string& account, bool resetHist, const std::array<float, 72>& feat) {
        return InferCmd("INFER", account, resetHist, feat.data(), feat.size());
    }

    NeuralSidecarResult InferAim(const std::string& account, bool resetHist, const std::array<float, 18>& feat) {
        return InferCmd("INFER_AIM", account, resetHist, feat.data(), feat.size());
    }

    NeuralSidecarResult InferReId(const std::string& account, const std::array<float, 64>& pairVec) {
        return InferCmd("INFER_REID", account, true, pairVec.data(), pairVec.size());
    }

    NeuralSidecarResult InferCmd(const char* cmd, const std::string& account, bool resetHist, const float* feat, size_t n) {
        NeuralSidecarResult r;
        if (!EnsureConnected()) return r;
        std::ostringstream req;
        req << cmd << " account=" << account << " reset=" << (resetHist ? 1 : 0) << " f="
            << std::fixed << std::setprecision(4);
        for (size_t i = 0; i < n; ++i) {
            if (i) req << ",";
            req << feat[i];
        }
        std::string reqLine = req.str() + "\n";
        if (send(sock, reqLine.c_str(), static_cast<int>(reqLine.size()), 0) <= 0) {
            Close();
            return r;
        }
        std::string resp;
        if (!RecvLine(sock, resp) || resp.rfind("ML_OK ", 0) != 0) {
            Close();
            return r;
        }
        auto kv = ParseKv(resp.substr(6));
        r.ok        = true;
        r.prob      = kv["prob"].empty() ? 0.0 : std::stod(kv["prob"]);
        r.oodEnergy = kv["ood"].empty() ? 0.0 : std::stod(kv["ood"]);
        r.clsName   = kv["cls"].empty() ? "UNKNOWN" : kv["cls"];
        r.band      = kv["band"].empty() ? "ML_CLEAN_ALLOW" : kv["band"];
        r.topPairs  = kv["pairs"].empty() ? "none" : kv["pairs"];
        r.latencyMs = kv["ms"].empty() ? 0.0 : std::stod(kv["ms"]);
        return r;
    }

    NeuralSidecarResult InferRawCmd(const std::string& reqLine) {
        NeuralSidecarResult r;
        if (!EnsureConnected()) return r;
        if (send(sock, reqLine.c_str(), static_cast<int>(reqLine.size()), 0) <= 0) {
            Close();
            return r;
        }
        std::string resp;
        if (!RecvLine(sock, resp) || resp.rfind("ML_OK ", 0) != 0) {
            Close();
            return r;
        }
        auto kv = ParseKv(resp.substr(6));
        r.ok        = true;
        r.prob      = kv["prob"].empty() ? 0.0 : std::stod(kv["prob"]);
        r.oodEnergy = kv["ood"].empty() ? 0.0 : std::stod(kv["ood"]);
        r.clsName   = kv["cls"].empty() ? "UNKNOWN" : kv["cls"];
        r.band      = kv["band"].empty() ? "ML_CLEAN_ALLOW" : kv["band"];
        r.topPairs  = kv["pairs"].empty() ? "none" : kv["pairs"];
        r.latencyMs = kv["ms"].empty() ? 0.0 : std::stod(kv["ms"]);
        return r;
    }

    NeuralSidecarResult InferSpooferDna(const std::string& acc, const std::string& dna32Csv) {
        return InferRawCmd("INFER_SPOOFER_DNA account=" + acc + " f=" + dna32Csv + "\n");
    }

    NeuralSidecarResult InferBioReId(const std::string& acc, const std::array<float, 26>& feat26) {
        std::ostringstream req;
        req << "INFER_BIO_REID account=" << acc << " f=" << std::fixed << std::setprecision(4);
        for (size_t i = 0; i < 26; ++i) { if (i) req << ","; req << feat26[i]; }
        return InferRawCmd(req.str() + "\n");
    }

    NeuralSidecarResult InferHumanPassport(const std::string& acc, double mat, const std::string& behav64Csv) {
        std::ostringstream req;
        req << "INFER_HUMAN_PASSPORT account=" << acc << " mat=" << std::fixed << std::setprecision(2) << mat
            << " f=" << behav64Csv << "\n";
        return InferRawCmd(req.str());
    }

    NeuralSidecarResult InferSelfBifurcation(const std::string& acc, const std::string& amb64Csv, const std::string& cmb64Csv) {
        std::ostringstream req;
        req << "INFER_SELF_BIFURCATION account=" << acc << " a=" << amb64Csv << " c=" << cmb64Csv << "\n";
        return InferRawCmd(req.str());
    }

    NeuralSidecarResult InferEntangled(const std::string& acc, const std::string& hw32Csv, const std::string& hum64Csv) {
        std::ostringstream req;
        req << "INFER_ENTANGLED account=" << acc << " hw=" << hw32Csv << " hum=" << hum64Csv << "\n";
        return InferRawCmd(req.str());
    }

    NeuralSidecarResult InferTitanV12(const std::string& acc, const std::string& feat96Csv) {
        return InferRawCmd("INFER_TITAN_V12 account=" + acc + " f=" + feat96Csv + "\n");
    }

    NeuralSidecarResult InferGnnGraph(const std::string& acc, int nNodes, int targetIdx,
                                      const std::vector<float>& featsFlat, const std::vector<float>& adjFlat) {
        std::ostringstream req;
        req << "INFER_GNN_GRAPH account=" << acc << " n=" << nNodes << " idx=" << targetIdx
            << " feats=" << std::fixed << std::setprecision(3);
        for (size_t i = 0; i < featsFlat.size(); ++i) { if (i) req << ","; req << featsFlat[i]; }
        req << " adj=";
        for (size_t i = 0; i < adjFlat.size(); ++i) { if (i) req << ","; req << adjFlat[i]; }
        return InferRawCmd(req.str() + "\n");
    }
};


struct ServerContext {
    int         port = 47777;
    int         mlSidecarPort = 0;
    std::string dbPath = "kry_server_db.txt";
    std::string incidentLogPath;
    std::string devLedgerPath;
    std::string sprtPath;
    std::string dossierPath;
    std::string humanPath;
    std::string adminToken = "KRY_ADMIN_SECRET_2026";
    std::string privacySalt = "KRY_PRIVACY_SALT_2026";
    std::string tenantBioHashSecret = "KRY_TENANT_ORTHO_Q_DEFAULT_2026";
    std::string federatedOraclePath;
    uint64_t    ttlDays = 0;
    uint64_t    cooldownDays = 0;
    uint32_t    pinnedBuildCrc = 0;
    bool        silentWaveMode = false;
    kry::AggressivenessPolicy srvPolicy = kry::MakePresetPolicy(kry::AggressivenessLevel::Competitive);

    std::vector<HardwareRecord>              db;
    std::map<std::string, DeviceLedgerEntry> devLedger;
    std::map<std::string, double>            sprtLedger;
    std::vector<HumanPassportRecord>         humanDb;
    std::map<std::string, SessionState>      sessions;
    MlSidecarClient                          mlSidecar;
};

struct TelemetryEvalCtx {
    std::map<std::string, std::string> kv;
    std::string acc;
    int         hvRisk = 0;
    std::string hvRatio = "1.0";
    std::string hvVendor = "BareMetal";
    std::string vmProof;
    bool        tpmSigVerified = false;
    std::string expectedCleanProof;
    bool        proofVerified = false;
    bool        serverDetectedSpoof = false;
    std::string spoofReason;
    bool        clientReportedSpoof = false;
    std::string clientSpoofWhy;
    HardwareRecord rec;
    bool        activePhysOk = true;
    bool        tpmQuoteOk = true;
    bool        initChainOk = true;
    int         subnetBans = 0;
    ServerFuzzyVerdict bestFuzzy;
    std::string linkedAcc;
    bool        directAccountBanned = false;
    bool        linkedVia2Hop = false;
    bool        linkedVia3Hop = false;
    DeviceLedgerAudit devAudit;
    bool        spooferDnaWaveHit = false;
    std::string spooferDnaTag = "CLEAN_NATIVE";

    void AddSpoofReason(const std::string& tag) {
        serverDetectedSpoof = true;
        if (!spoofReason.empty()) spoofReason += "+";
        spoofReason += tag;
    }
};

} // namespace kry_srv
