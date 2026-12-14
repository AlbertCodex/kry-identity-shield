#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "live_session_internal.hpp"
#include "ban_tracers.hpp"
#include "forensics_v5.hpp"
#include "kernel_bridge.hpp"
#include "kry_crypto.hpp"
#include "silicon_anchors.hpp"
#include "spoof_ml.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

namespace kry {

namespace ls_detail {
std::map<std::string, std::string> ParseKvLine(const std::string& line) {
    std::map<std::string, std::string> kv;
    std::istringstream iss(line);
    std::string tok;
    while (iss >> tok) {
        auto eq = tok.find('=');
        if (eq != std::string::npos) kv[tok.substr(0, eq)] = tok.substr(eq + 1);
    }
    return kv;
}

std::string SanitizeTok(std::string s) {
    if (s.empty()) return "none";
    for (char& c : s) {
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') c = '_';
    }
    return s;
}

std::string CanonAlnumUpper(const std::string& s) {
    std::string out;
    for (unsigned char c : s) {
        if (std::isalnum(c)) out.push_back(static_cast<char>(std::toupper(c)));
    }
    return out.empty() ? std::string("none") : out;
}

bool TcpSendLine(SOCKET s, const std::string& msg) {
    std::string line = msg + "\n";
    return send(s, line.c_str(), static_cast<int>(line.size()), 0) > 0;
}

bool TcpRecvLine(SOCKET s, std::string& out) {
    out.clear();
    char ch = 0;
    while (true) {
        int r = recv(s, &ch, 1, 0);
        if (r <= 0) return !out.empty();
        if (ch == '\n') break;
        if (ch != '\r') out.push_back(ch);
        if (out.size() > 16384) break;
    }
    return true;
}

bool QueryGamePipe(const std::string& req, std::string& outResp) {
    outResp.clear();
    if (!WaitNamedPipeW(kGamePipeName, 500)) return false;
    HANDLE hPipe = CreateFileW(kGamePipeName, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    if (hPipe == INVALID_HANDLE_VALUE) return false;

    DWORD mode = PIPE_READMODE_MESSAGE;
    SetNamedPipeHandleState(hPipe, &mode, nullptr, nullptr);

    DWORD written = 0;
    BOOL ok = WriteFile(hPipe, req.c_str(), static_cast<DWORD>(req.size()), &written, nullptr);
    if (ok) {
        char buf[1024]{};
        DWORD readBytes = 0;
        if (ReadFile(hPipe, buf, sizeof(buf) - 1, &readBytes, nullptr) && readBytes > 0) {
            outResp.assign(buf, readBytes);
        }
    }
    CloseHandle(hPipe);
    return !outResp.empty();
}

} // namespace ls_detail

using namespace kry::ls_detail;

bool SendServerShutdown(const std::string& host, int port, const std::string& adminToken) {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return false;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<u_short>(port));
    inet_pton(AF_INET, host.c_str(), &addr.sin_addr);
    bool ok = false;
    if (connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) {
        TcpSendLine(s, "SHUTDOWN token=" + SanitizeTok(adminToken));
        std::string r;
        if (TcpRecvLine(s, r)) {
            std::cout << "[AGENT-ADMIN] Server reply: " << r << "\n";
            ok = (r.find("OK ") == 0);
        }
    }
    closesocket(s);
    WSACleanup();
    return ok;
}

bool SendServerFlushBanWave(const std::string& host, int port, const std::string& adminToken) {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return false;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<u_short>(port));
    inet_pton(AF_INET, host.c_str(), &addr.sin_addr);
    bool ok = false;
    if (connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) {
        TcpSendLine(s, "FLUSH_BAN_WAVE token=" + SanitizeTok(adminToken));
        std::string r;
        if (TcpRecvLine(s, r)) {
            std::cout << "[AGENT-ADMIN] Server wave reply: " << r << "\n";
            ok = (r.find("OK ") == 0);
        }
    }
    closesocket(s);
    WSACleanup();
    return ok;
}

int RunLiveSession(const LiveSessionConfig& cfg,
                   const AttestationStatus& att,
                   const AntiSpooferReport& antiSpoof) {
    if (!cfg.consent) {
        std::cerr << "[AGENT-LIVE] Hardware telemetry requires explicit user consent (--consent).\n";
        return 1;
    }

    // Generate ephemeral ECDH P-256 keypair for transport key agreement (no static wire PSK)
    EcdhP256Session cliEcdh;
    if (!cliEcdh.Generate()) {
        std::cerr << "[AGENT-LIVE] ECDH P-256 keygen failed.\n";
        return 1;
    }

    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 1;

    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<u_short>(cfg.port));
    inet_pton(AF_INET, cfg.host.c_str(), &addr.sin_addr);

    if (connect(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        std::cerr << "[AGENT-LIVE] Failed to connect to KRY_Server at " << cfg.host << ":" << cfg.port << "\n";
        closesocket(sock);
        WSACleanup();
        return 1;
    }

    std::cout << "[AGENT-LIVE] Connected to KRY_Server " << cfg.host << ":" << cfg.port
              << " | Account=" << cfg.account << " | PrivacyConsent=YES"
              << (cfg.simPartialSpoof ? " | Mode=SIM_PARTIAL_SPOOF" : "")
              << (cfg.simInnocentTwinPc ? " | Mode=SIM_INNOCENT_TWIN_PC" : "")
              << (cfg.simForgeProof ? " | Mode=SIM_FORGE_PROOF" : "")
              << (cfg.simMidMatchRotSpoof ? " | Mode=SIM_MIDMATCH_SPOOF" : "")
              << (cfg.simHvRogue ? " | Mode=SIM_HV_ROGUE" : "")
              << (cfg.simLegacyDriver ? " | Mode=SIM_LEGACY_DRIVER" : "")
              << (cfg.simSubnetTaint ? " | Mode=SIM_SUBNET_TAINT" : "")
              << (cfg.simLegitGpuSwap ? " | Mode=SIM_LEGIT_GPU_SWAP" : "")
              << (cfg.simSsdUpgradeOnly ? " | Mode=SIM_SSD_UPGRADE_ONLY" : "")
              << (cfg.simBenignUsbHotplug ? " | Mode=SIM_BENIGN_USB_HOTPLUG" : "")
              << (cfg.simMidMatchMlSpoofer ? " | Mode=SIM_MIDMATCH_ML_SPOOFER" : "")
              << (!cfg.simScpslProfile.empty() ? (" | Mode=SIM_SCPSL_" + cfg.simScpslProfile) : "")
              << " | Policy=" << AggressivenessName(cfg.policy.level) << "\n";

    // 1. HELLO with consent + client ephemeral ECDH P-256 public key
    TcpSendLine(sock, "HELLO account=" + SanitizeTok(cfg.account) + " consent=1 ecdh=" + cliEcdh.pubBlobHex);
    std::string chalLine;
    if (!TcpRecvLine(sock, chalLine) || chalLine.rfind("CHALLENGE ", 0) != 0) {
        std::cerr << "[AGENT-LIVE] Server rejected HELLO: " << chalLine << "\n";
        closesocket(sock);
        WSACleanup();
        return 1;
    }

    auto chalKv = ParseKvLine(chalLine);
    std::string nonceHex = chalKv["nonce"];
    uint64_t nonce = nonceHex.empty() ? 0ULL : std::strtoull(nonceHex.c_str(), nullptr, 16);
    std::string srvEcdhPub = chalKv["ecdh"];
    auto vmBytes = HexToBytes(chalKv["vm"]);
    std::string privacySalt = chalKv["salt"].empty() ? "KRY_PRIVACY_SALT_2026" : chalKv["salt"];
    uint64_t physSeed = chalKv["physSeed"].empty() ? (nonce ^ 0xA5A55A5AULL) : std::strtoull(chalKv["physSeed"].c_str(), nullptr, 16);
    uint64_t reflexSeed = chalKv["reflexSeed"].empty() ? (nonce ^ 0x5A5AA5A5ULL) : std::strtoull(chalKv["reflexSeed"].c_str(), nullptr, 16);

    std::string sharedHex = cliEcdh.DeriveMacKeyHex(srvEcdhPub);
    if (sharedHex.empty()) {
        std::cerr << "[AGENT-LIVE] ECDH P-256 key derivation failed.\n";
        closesocket(sock);
        WSACleanup();
        return 1;
    }
    std::string sessionMacKey = HmacSha256HexStr(sharedHex, nonceHex);

    // 2. Pair with KRY_GameClient via \\.\pipe\kry_ipc
    uint32_t gamePid = 0;
    std::string gameTok = "no_game_client";
    std::string canaryState = "NONE";
    bool gamePaired = false;
    {
        std::string pong;
        std::ostringstream ping;
        ping << "PING " << std::hex << nonce;
        if (QueryGamePipe(ping.str(), pong)) {
            auto pkv = ParseKvLine(pong);
            if (!pkv["pid"].empty()) {
                gamePid = static_cast<uint32_t>(std::stoul(pkv["pid"]));
                gameTok = pkv["token"];
                canaryState = pkv["canary"];
                gamePaired = true;
                std::cout << "[AGENT-LIVE] Paired with KRY_GameClient PID=" << gamePid
                          << " | Canary=" << canaryState << " | MutualToken=" << gameTok << "\n";
            }
        } else {
            std::cout << "[AGENT-LIVE] KRY_GameClient not running (monitoring self PID=" << GetCurrentProcessId() << ")\n";
        }
    }

    // 3-5. Build Salted Hardware/OS/Biometric/Atlas Telemetry Payload & Run Ephemeral VM
    LiveTelemetryState st;
    BuildInitialTelemetryPayload(cfg, att, antiSpoof, nonce, nonceHex, privacySalt, physSeed, reflexSeed,
                                 vmBytes, gamePaired, gamePid, gameTok, st);
    std::string& telPayload          = st.telPayload;
    std::string& tracerDir           = st.tracerDir;
    std::string& localSpoofWhy       = st.localSpoofWhy;
    std::string& effCloudEvid        = st.effCloudEvid;
    int&         effCloudConf        = st.effCloudConf;
    std::string& effVmEvid           = st.effVmEvid;
    int&         effVmConf           = st.effVmConf;
    std::string& effDramHash         = st.effDramHash;
    std::string& effNvmeCurve        = st.effNvmeCurve;
    std::string& curHashChain        = st.curHashChain;
    uint32_t&    seq                 = st.seq;
    uint32_t&    effResetCnt         = st.effResetCnt;
    int&         effLegacyDrv        = st.effLegacyDrv;
    double&      effGpuPpm           = st.effGpuPpm;
    double&      effAudPpm           = st.effAudPpm;
    double&      effVbPpm            = st.effVbPpm;
    double&      effSmtNs            = st.effSmtNs;
    double&      effCcdNs            = st.effCcdNs;
    bool&        midMatchSpoofActive = st.midMatchSpoofActive;
    bool&        reidMidLeak         = st.reidMidLeak;
    bool&        v5ModStomp          = st.v5ModStomp;
    bool&        v5SleepObf          = st.v5SleepObf;
    bool&        v5HashTamper        = st.v5HashTamper;
    bool&        v5PhysReplay        = st.v5PhysReplay;
    bool&        v5SprtSlowDrip      = st.v5SprtSlowDrip;
    VmExecContext& vctx              = st.vctx;

    TcpSendLine(sock, telPayload + " sig=" + HmacSha256HexStr(sessionMacKey, telPayload));

    std::string verdictLine;
    if (!TcpRecvLine(sock, verdictLine)) {
        closesocket(sock);
        WSACleanup();
        return 1;
    }
    std::cout << "[AGENT-LIVE] Server Verdict: " << verdictLine << "\n";
    std::cout.flush();

    if (verdictLine.find("VERDICT BAN") != std::string::npos) {
        auto vkv = ParseKvLine(verdictLine);
        if (!vkv["tracerIssue"].empty() && vkv["tracerIssue"] != "none") {
            int planted = PlantAllBanTracers(tracerDir, vkv["tracerIssue"]);
            std::cout << "[AGENT-LIVE] Planted " << planted << "/14 Self-Healing Post-Ban Tracers (DPAPI+TripleADS+StegoINI+HiveShadow+CredVault).\n";
            std::cout.flush();
        }
        if (gamePaired) {
            std::string bye;
            QueryGamePipe("KICK " + verdictLine, bye);
        }
        closesocket(sock);
        WSACleanup();
        return 2;
    }
    if (verdictLine.find("VERDICT GATE_EXIT_CLOUD_PC") != std::string::npos) {
        auto vkv = ParseKvLine(verdictLine);
        std::string cT = vkv["cloudType"].empty() ? "CLOUD_PC" : vkv["cloudType"];
        std::string ev = vkv["evidence"].empty() ? effCloudEvid : vkv["evidence"];
        std::cout << "[AGENT-LIVE] Cloud PC / remote desktop session detected (" << cT
                  << "). Launching via Cloud PCs or remote desktop sessions is not permitted (NO BAN).\n";
        std::cout << "[AGENT-LIVE] CloudType=" << cT << " | Confidence=" << (vkv["conf"].empty() ? std::to_string(effCloudConf) : vkv["conf"])
                  << "/100 | Evidence=" << ev << "\n";
        std::cout.flush();
        closesocket(sock);
        WSACleanup();
        return 7;
    }
    if (verdictLine.find("VERDICT GATE_EXIT_VM") != std::string::npos) {
        auto vkv = ParseKvLine(verdictLine);
        std::string vmT = vkv["vmType"].empty() ? "VIRTUAL_MACHINE" : vkv["vmType"];
        std::string ev  = vkv["evidence"].empty() ? effVmEvid : vkv["evidence"];
        std::cout << "[AGENT-LIVE] Please exit the virtual machine (VM detected: " << vmT
                  << "). Launching inside virtual machines is not permitted (NO BAN).\n";
        std::cout << "[AGENT-LIVE] VMType=" << vmT << " | Confidence=" << (vkv["conf"].empty() ? std::to_string(effVmConf) : vkv["conf"])
                  << "/100 | Evidence=" << ev << "\n";
        std::cout.flush();
        closesocket(sock);
        WSACleanup();
        return 6;
    }
    if (verdictLine.find("VERDICT GATE_REMEDIATE") != std::string::npos) {
        std::cout << "[AGENT-LIVE] PRE-LAUNCH COMPLIANCE GATE (NO BAN): Disable/update flagged items above and relaunch.\n";
        std::cout.flush();
        closesocket(sock);
        WSACleanup();
        return 4;
    }
    if (verdictLine.find("VERDICT GATE_DISABLE_SPOOFER") != std::string::npos) {
        auto vkv = ParseKvLine(verdictLine);
        std::string incId = vkv["incidentId"].empty() ? "KRYINC-UNKNOWN" : vkv["incidentId"];
        std::string rsn   = vkv["reason"].empty() ? localSpoofWhy : vkv["reason"];
        std::string receiptDir = !cfg.incidentLogDir.empty() ? cfg.incidentLogDir : (tracerDir + "_incidents");
        CreateDirectoryA(receiptDir.c_str(), nullptr);
        std::string receiptPath = receiptDir + "\\" + incId + ".json";
        std::ofstream rf(receiptPath, std::ios::trunc);
        if (rf.is_open()) {
            rf << "{\n"
               << "  \"incidentId\": \"" << incId << "\",\n"
               << "  \"account\": \"" << SanitizeTok(cfg.account) << "\",\n"
               << "  \"verdict\": \"GATE_DISABLE_SPOOFER (NO_BAN)\",\n"
               << "  \"fuzzyScore\": \"" << (vkv["fuzzy"].empty() ? "0" : vkv["fuzzy"]) << "/100\",\n"
               << "  \"reasons\": \"" << rsn << "\",\n"
               << "  \"localSpoofWhy\": \"" << SanitizeTok(localSpoofWhy) << "\",\n"
               << "  \"message\": \"Disable HWID spoofer / conflicting driver before launch; appeal using this incidentId if false positive.\"\n"
               << "}\n";
        }
        std::cout << "[AGENT-LIVE] Please disable your HWID spoofer. Hardware or driver spoofing was detected (NO BAN - no prior ban link proven).\n";
        std::cout << "[AGENT-LIVE] IncidentId=" << incId << " | Reasons=" << rsn << " | AppealReceipt=" << receiptPath << "\n";
        std::cout.flush();
        closesocket(sock);
        WSACleanup();
        return 5;
    }

    // 6. Continuous ECDH-Authenticated Heartbeat Loop + Real-Time ML Spoof & Leak Correlator
    auto rtBase = CaptureRuntimeBaseline();
    SpoofMlScorer mlScorer;
    auto initVkv = ParseKvLine(verdictLine);
    int initialFuzzyScore = initVkv["fuzzy"].empty() ? 0 : std::stoi(initVkv["fuzzy"]);
    bool watchModeActive = (initVkv["watchMode"] == "1");

    ULONGLONG startMs = GetTickCount64();
    uint64_t curNonce = nonce;
    std::vector<uint8_t> curVm = vmBytes;
    int beatNum = 0;

    while (GetTickCount64() - startMs < static_cast<ULONGLONG>(cfg.seconds) * 1000ULL) {
        // Keep 500ms pacing even in SHADOW_WATCH so background probing never increases CPU or frame-time jitter
        Sleep(500);
        beatNum++;
        seq++;

        if (cfg.simMidMatchRotSpoof && beatNum >= 3) {
            midMatchSpoofActive = true;
        }

        auto rtDiff = ProbeRuntimeHeartbeatDiff(rtBase);
        int liveNtSplit = 0;
        if (watchModeActive) {
            LARGE_INTEGER qf{}, qt0{}, qt1{};
            QueryPerformanceFrequency(&qf);
            QueryPerformanceCounter(&qt0);
            AntiSpooferReport adv;
            VerifyWinApiVsNtDirect(adv);
            bool ranUsbPnP = (beatNum == 1 || (beatNum % 8) == 0); // Throttle SetupDi PnP scan to once per 4s!
            if (ranUsbPnP) CollectPhysicalUsbPortGeometry(adv);
            QueryPerformanceCounter(&qt1);
            long long costUs = (qf.QuadPart > 0) ? ((qt1.QuadPart - qt0.QuadPart) * 1000000LL / qf.QuadPart) : 0;
            std::cout << "[AGENT-LIVE] [SHADOW-INTERROGATION] Elevated beat #" << beatNum
                      << " NtVsWinAPI=" << (adv.ntApiSplitDetected ? "SPLIT_HOOK" : "MATCH")
                      << " | PnP_USB=" << (ranUsbPnP ? (std::to_string(adv.usbPortNodeCount) + "(" + adv.usbPortGeometryHash + ")") : "THROTTLED_OK")
                      << " | cost=" << costUs << "us\n";
            std::cout.flush();
            if (adv.ntApiSplitDetected) { liveNtSplit = 1; rtDiff.regHwChanged = true; }
        }
        if (cfg.simBenignUsbHotplug && beatNum >= 2) {
            rtDiff.usbCountDelta = 1;
        }
        if (cfg.simMidMatchMlSpoofer && beatNum >= 3) {
            rtDiff.driversAdded = 1;
            rtDiff.macOrGwChanged = true;
            rtDiff.regHwChanged = true;
        }

        SpoofMlFeatures mlF;
        mlF.tpmResetOrUnpinned  = (effResetCnt > 0) ? 1.0 : (antiSpoof.tpmEkCertCaPinned ? 0.0 : 0.35);
        mlF.bootOrAcpiLeak      = (antiSpoof.acpiCrossConflict || antiSpoof.ctrlSysInfoSplit ||
                                   antiSpoof.mountedDevicesMismatch || antiSpoof.smbiosLowEntropy ||
                                   antiSpoof.nicLaaPermSpoofed) ? 1.0 : 0.0;
        mlF.cleanerOrTimeline   = (antiSpoof.cleanerWipeSuspected || antiSpoof.timelineAnomaly) ? 1.0 : 0.0;
        mlF.byovdOrKernelTrace  = (effLegacyDrv > 0 || antiSpoof.kernelSpoofTraceCount > 0) ? 1.0 : 0.0;
        mlF.fuzzySiliconEcho    = (std::min)(1.0, static_cast<double>(initialFuzzyScore) / 100.0);
        mlF.midMatchDriverLoaded= (rtDiff.driversAdded > 0) ? 1.0 : 0.0;
        mlF.midMatchHwOrWmiDrift= rtDiff.regHwChanged ? 1.0 : 0.0;
        mlF.midMatchMacOrArpShift= rtDiff.macOrGwChanged ? 1.0 : 0.0;
        mlF.midMatchUsbHotplug  = (rtDiff.usbCountDelta > 0) ? 1.0 : 0.0;
        mlF.midMatchClockOrExec = (rtDiff.beatClockRatio < 0.78 || rtDiff.beatClockRatio > 1.28) ? 1.0 : 0.0;
        int gameAlive = 1;
        std::string curTok = "no_game_client";
        std::string curCanary = "NONE";
        int sdkHvRisk = 0, sdkIntegrity = 0, sdkVmt = 0, sdkPrivExec = 0, sdkHoney = 0, sdkInputAnom = 0, sdkOverlays = 0;
        if (gamePaired) {
            std::string pong;
            std::ostringstream ping;
            ping << "PING " << std::hex << curNonce;
            if (QueryGamePipe(ping.str(), pong)) {
                auto pkv = ParseKvLine(pong);
                curTok = pkv["token"];
                curCanary = pkv["canary"];
                if (!pkv["hvRisk"].empty())    sdkHvRisk    = std::stoi(pkv["hvRisk"]);
                if (!pkv["integrity"].empty()) sdkIntegrity = std::stoi(pkv["integrity"]);
                if (!pkv["vmt"].empty())       sdkVmt       = std::stoi(pkv["vmt"]);
                if (!pkv["privExec"].empty())  sdkPrivExec  = std::stoi(pkv["privExec"]);
                if (!pkv["honey"].empty())     sdkHoney     = std::stoi(pkv["honey"]);
                if (!pkv["inputAnom"].empty()) sdkInputAnom = std::stoi(pkv["inputAnom"]);
                if (!pkv["overlays"].empty())  sdkOverlays  = std::stoi(pkv["overlays"]);
            } else {
                gameAlive = 0;
            }
        }
        if (sdkPrivExec > 0) mlF.midMatchClockOrExec = (std::max)(mlF.midMatchClockOrExec, 0.7);
        auto mlRes = mlScorer.Evaluate(mlF);

        vctx.sessionNonce = curNonce;
        vctx.gamePipeToken = curTok;
        auto beatVm = ExecuteEphemeralVm(curVm, vctx);

        std::string holder = beatVm.foreignHandleHolders.empty() ? "none" : SanitizeTok(beatVm.foreignHandleHolders[0]);
        std::ostringstream hb;
        hb << "HEARTBEAT account=" << SanitizeTok(cfg.account)
           << " seq=" << seq
           << " gameAlive=" << gameAlive
           << " canary=" << SanitizeTok(curCanary)
           << " hvRisk=" << (std::max)(att.hv.hvRiskScore, sdkHvRisk)
           << " integrity=" << sdkIntegrity
           << " vmt=" << sdkVmt
           << " privExec=" << sdkPrivExec
           << " honey=" << sdkHoney
           << " inputAnom=" << sdkInputAnom
           << " overlays=" << sdkOverlays
           << " scrutiny=" << beatVm.scrutinyHandles
           << " drvAdd=" << rtDiff.driversAdded
           << " macShift=" << (rtDiff.macOrGwChanged ? 1 : 0)
           << " hwShift=" << (rtDiff.regHwChanged ? 1 : 0)
           << " usbDelta=" << rtDiff.usbCountDelta
           << " clkDrift=" << ((rtDiff.beatClockRatio < 0.78 || rtDiff.beatClockRatio > 1.28) ? 1 : 0)
           << " ntSplit=" << liveNtSplit;

        // Build 18-feature Behavioral/AimGuard kinematic vector + silent WS trap / Ghost Entity hooks
        int wsTrapBeat = (cfg.simAimProfile == "ws_trap" && beatNum >= 2) ? 1 : 0;
        int ghostHitBeat = (cfg.simAimProfile == "wallhack_ghost" && beatNum >= 3) ? 1 : 0;
        std::array<float, 18> aimF{};
        // Clean human casual baseline
        aimF = { 0.25f, 0.0f, 0.34f, 0.28f, 0.22f, 0.30f, 0.42f, 0.28f, 0.72f, 0.04f, 0.0f, 0.62f, 0.45f, 0.18f, 0.12f, 0.0f, 0.05f, 0.04f };
        if (cfg.simAimProfile == "pro") {
            // Cracked 1000Hz Pro Player flick: fast angular speed & high snap, BUT 1 mouse hDevice, natural overshoot & human phase lag!
            aimF = { 0.25f, 0.0f, 0.26f, 0.88f, 0.84f, 0.58f, 0.32f, 0.26f, 0.60f, 0.12f, 0.0f, 0.46f, 0.34f, 0.48f, 0.52f, 0.0f, 0.05f, 0.03f };
        } else if (cfg.simAimProfile == "dma_kmbox" && beatNum >= 2) {
            // Invisible 2nd-PC DMA + KMBox dual-hDevice aimbot (0 drivers, 0 hooks!)
            aimF = { 0.75f, 0.0f, 0.05f, 0.72f, 0.65f, 0.10f, 0.06f, 0.02f, 0.11f, 0.52f, 0.0f, 0.26f, 0.06f, 0.86f, 0.90f, 0.35f, 0.25f, 0.03f };
        } else if (cfg.simAimProfile == "aimbot" && beatNum >= 2) {
            // Humanized Smooth Aimbot
            aimF = { 0.25f, 0.20f, 0.08f, 0.68f, 0.55f, 0.12f, 0.07f, 0.03f, 0.14f, 0.20f, 0.0f, 0.32f, 0.09f, 0.82f, 0.88f, 0.15f, 0.20f, 0.04f };
        } else if (cfg.simAimProfile == "wallhack_ghost" && beatNum >= 2) {
            // DMA Wallhack pre-aiming through walls + Ghost Entity lock
            aimF = { 0.25f, 0.0f, 0.30f, 0.42f, 0.36f, 0.28f, 0.36f, 0.22f, 0.55f, 0.88f, (ghostHitBeat ? 1.0f : 0.40f), 0.34f, 0.25f, 0.32f, 0.55f, 0.85f, 0.35f, 0.04f };
        }
        // Ring-0 Kernel X-Ray probe (uses live \\.\KRY_Kernel_V1 if loaded, else optional --sim-ring0 benchmark profile)
        auto kSnap = ProbeKernelXRay(gamePaired ? gamePid : GetCurrentProcessId(), (beatNum % 2 == 1));
        int r0Conn = kSnap.driverConnected ? 1 : 0;
        int r0ObStrip = static_cast<int>(kSnap.report.obStrippedHandleCount);
        int r0ObThr = static_cast<int>(kSnap.report.obThreadStrippedCount);
        int r0Unbacked = static_cast<int>(kSnap.report.unbackedSysThreadCount);
        int r0NmiUnb = static_cast<int>(kSnap.report.nmiUnbackedRipCount);
        int r0IrpMask = static_cast<int>(kSnap.report.irpHookMask);
        int r0InlineMask = static_cast<int>(kSnap.report.irpInlineHookMask);
        int r0RemThr = static_cast<int>(kSnap.report.remoteThreadInjectCount);
        int r0GameRwx = static_cast<int>(kSnap.report.gameRwxRegions);
        int r0Byovd = static_cast<int>(kSnap.report.byovdImageLoadCount + kSnap.report.byovdServiceResidualCount);
        int r0Dse = static_cast<int>(kSnap.report.dseTamperSuspected);
        int r0KdDbg = static_cast<int>(kSnap.report.kdDebuggerAttached);
        int r0PcieDma = static_cast<int>(kSnap.report.pcieDmaRiskFlags);
        int r0HvCyc = static_cast<int>(kSnap.report.kernelRdtscCpuidCycles);
        int r0SelfTamp = (kSnap.driverConnected && kSnap.report.selfIntegrityIntact == 0 && kSnap.report.selfCodeHash32 != 0) ? 1 : 0;
        int r0FltBlock = static_cast<int>(kSnap.report.fltBlockedTamperWrites);
        int r0FltDrop  = static_cast<int>(kSnap.report.fltSuspiciousSysOrDllDrops);
        int r0HwTruth  = kSnap.hwTruthMismatch ? 1 : 0;

        if (!cfg.simRing0Profile.empty()) {
            r0Conn = 1;
            if (r0HvCyc == 0) r0HvCyc = 210;
            if (cfg.simRing0Profile == "kdmapper" && beatNum >= 2) {
                r0Unbacked = 1;
            } else if (cfg.simRing0Profile == "nmi_shellcode" && beatNum >= 2) {
                r0NmiUnb = 1; // Hijacked legitimate thread / DPC shellcode caught ONLY by All-Core IPI/NMI!
            } else if (cfg.simRing0Profile == "irp_hook" && beatNum >= 2) {
                r0IrpMask = static_cast<int>(KRY_IRP_HOOK_DISK | KRY_IRP_HOOK_NDIS | KRY_IRP_HOOK_TPM);
            } else if (cfg.simRing0Profile == "inline_detour" && beatNum >= 2) {
                r0InlineMask = static_cast<int>(KRY_IRP_HOOK_STORNVME | KRY_IRP_HOOK_MOUCLASS);
            } else if (cfg.simRing0Profile == "thread_hijack" && beatNum >= 2) {
                r0ObThr = 4;
            } else if (cfg.simRing0Profile == "vad_rwx" && beatNum >= 2) {
                r0GameRwx = 2;
                r0ObStrip = 2;
            } else if (cfg.simRing0Profile == "self_tamper" && beatNum >= 2) {
                r0SelfTamp = 1;
            } else if (cfg.simRing0Profile == "flt_tamper" && beatNum >= 2) {
                r0FltBlock = 1; // FS Minifilter blocked overwrite of KRY_SDK.dll
            } else if (cfg.simRing0Profile == "hw_truth_split" && beatNum >= 2) {
                r0HwTruth = 1; // Ring-3 GetSystemFirmwareTable diverges from Ring-0 RSMB/ACPI truth
            } else if (cfg.simRing0Profile == "flt_drop_fp" && beatNum >= 2) {
                r0FltDrop = 1; // Installer/Temp .sys drop without tamper/execution -> Zero-FP ALLOW!
            } else if (cfg.simRing0Profile == "ob_strip" && beatNum >= 2) {
                r0ObStrip = 6;
            } else if (cfg.simRing0Profile == "byovd_soft" && beatNum >= 2) {
                r0Byovd = 1;
            } else if (cfg.simRing0Profile == "overlay_fp" && beatNum >= 2) {
                r0ObStrip = 1; // Benign MSI Afterburner / OBS single handle bump -> Zero-FP ALLOW!
            } else if (cfg.simRing0Profile == "dev_kd" && beatNum >= 2) {
                r0KdDbg = 1;   // Clean developer with KdDebugger -> Dynamic Trust drop, NO FALSE BAN!
            } else if (cfg.simRing0Profile == "dma_pcie" && beatNum >= 2) {
                r0PcieDma = static_cast<int>(KRY_DMA_FPGA_VENDOR_FOUND | KRY_DMA_IOMMU_INACTIVE);
            } else if (cfg.simRing0Profile == "hv_ring1" && beatNum >= 2) {
                r0HvCyc = 3420;
            }
        }

        int uf30EtwBlind = cfg.liveEtwBlinded ? 1 : 0;
        double uf30ExtGpu = cfg.liveExtGpuPct;
        int uf30HidCom = cfg.liveHidComBridges;
        int uf30RopViol = cfg.liveRopViolations;
        int uf30HydraHits = cfg.liveHydraHits;
        int uf30FossilWiped = (antiSpoof.setupApiWiped || antiSpoof.winsatCleanerWipe) ? 1 : 0;
        int uf30ZeroDayOod = 0;

        if (!cfg.simUserFirst30.empty() && beatNum >= 2) {
            if (cfg.simUserFirst30 == "etw_blind") {
                uf30EtwBlind = 1;
            } else if (cfg.simUserFirst30 == "hydra_ring0_reader") {
                uf30HydraHits = 2; // Ring-0 MmCopyVirtualMemory reader tripped 2 Hydra PAGE_READONLY mines!
            } else if (cfg.simUserFirst30 == "rop_spoof") {
                uf30RopViol = 1;   // Internal jmp rbx return-address spoofing caught by RtlVirtualUnwind!
            } else if (cfg.simUserFirst30 == "ai_yolo_gpu") {
                uf30ExtGpu = 34.5; // External YOLO/TensorRT burning 34.5% GPU Compute
                uf30HidCom = 1;    // Arduino/KMBox COM bridge
                aimF = { 0.75f, 0.0f, 0.06f, 0.70f, 0.62f, 0.11f, 0.06f, 0.02f, 0.12f, 0.50f, 0.0f, 0.25f, 0.07f, 0.85f, 0.89f, 0.30f, 0.25f, 0.03f };
            } else if (cfg.simUserFirst30 == "fossil_cleaner") {
                uf30FossilWiped = 1;
            } else if (cfg.simUserFirst30 == "zeroday_ood_combo") {
                // UNSEEN ZERO-DAY COMBINATION: never explicitly trained as a supervised class!
                // Moderate external GPU + HID/COM + fossil wipe + weird clock jitter + subtle aim smoothing
                uf30ZeroDayOod = 1;
                uf30ExtGpu = 26.0;
                uf30HidCom = 2;
                uf30FossilWiped = 1;
                aimF = { 0.55f, 0.15f, 0.14f, 0.54f, 0.48f, 0.18f, 0.15f, 0.09f, 0.25f, 0.38f, 0.0f, 0.38f, 0.18f, 0.62f, 0.66f, 0.20f, 0.30f, 0.04f };
            } else if (cfg.simUserFirst30 == "blender_fp") {
                // ZERO-FP CONTROL: Artist rendering in Blender (40% GPU Compute) with 100% legit casual human aim!
                uf30ExtGpu = 40.0;
            } else if (cfg.simUserFirst30 == "arduino_dev_fp") {
                // ZERO-FP CONTROL: Hardware dev with Arduino plugged into COM3, 100% legit human aim & clean OS!
                uf30HidCom = 1;
            }
        }

        int reidMidLeakNow = (reidMidLeak && beatNum >= 2) ? 1 : 0;
        hb << " wsTrap=" << wsTrapBeat
           << " unbackedThr=0"
           << " ghostHit=" << ghostHitBeat
           << " reidLeak=" << reidMidLeakNow
           << " leakPcie=" << (reidMidLeakNow ? PrivacyHashAnchor(privacySalt, "pcie", antiSpoof.pcieTopoHash) : "none")
           << " leakHid=" << (reidMidLeakNow ? PrivacyHashAnchor(privacySalt, "hidf", antiSpoof.hidFleetHash) : "none")
           << " leakPuf4=" << (reidMidLeakNow ? PrivacyHashAnchor(privacySalt, "puf4", antiSpoof.siliconPuf4CrystalHash) : "none")
           << " leakAcpi=" << (reidMidLeakNow ? PrivacyHashAnchor(privacySalt, "acpidir", antiSpoof.acpiTableDirHash) : "none")
           << " leakAud=" << (reidMidLeakNow ? PrivacyHashAnchor(privacySalt, "audhw", antiSpoof.audioHardwareHash) : "none")
           << " leakGpuSkew=" << (reidMidLeakNow ? PrivacyHashAnchor(privacySalt, "gskew", antiSpoof.gpuEuSkewHash) : "none")
           << " leakGpuCurve=" << (reidMidLeakNow ? PrivacyHashAnchor(privacySalt, "gpucrv", antiSpoof.gpuMultiCurveHash) : "none")
           << " leakGpuPpm=" << std::fixed << std::setprecision(1) << (reidMidLeakNow ? antiSpoof.gpuQpcPpmDrift : effGpuPpm)
           << " leakAudPpm=" << std::fixed << std::setprecision(1) << (reidMidLeakNow ? antiSpoof.audioDspQpcPpm : effAudPpm)
           << " leakVbPpm=" << std::fixed << std::setprecision(1) << (reidMidLeakNow ? antiSpoof.vblankQpcPpm : effVbPpm)
           << " leakSmtNs=" << std::fixed << std::setprecision(1) << (reidMidLeakNow ? antiSpoof.cpuSmtNs : effSmtNs)
           << " leakCcdNs=" << std::fixed << std::setprecision(1) << (reidMidLeakNow ? antiSpoof.cpuCrossCcdNs : effCcdNs)
           << " leakPcieCnt=" << (reidMidLeakNow ? antiSpoof.pcieSlotCount : 0)
           << " leakAcpiBytes=" << (reidMidLeakNow ? antiSpoof.acpiDirTotalBytes : 0u)
           << " leakHidCnt=" << (reidMidLeakNow ? antiSpoof.hidFleetCount : 0)
           << " leakAudCnt=" << (reidMidLeakNow ? antiSpoof.audioHwEndpointCount : 0)
           << " leakRamMb=" << (reidMidLeakNow ? antiSpoof.installedRamMb : 0ULL)
           << " leakDiskGb=" << (reidMidLeakNow ? antiSpoof.totalLogicalDiskGb : 0ULL)
           << " uf30Etw=" << uf30EtwBlind
           << " uf30Gpu=" << std::fixed << std::setprecision(1) << uf30ExtGpu
           << " uf30HidCom=" << uf30HidCom
           << " uf30Rop=" << uf30RopViol
           << " uf30Hydra=" << uf30HydraHits
           << " uf30Fossil=" << uf30FossilWiped
           << " uf30OodSim=" << uf30ZeroDayOod
           << " r0Conn=" << r0Conn
           << " r0ObStrip=" << r0ObStrip
           << " r0ObThr=" << r0ObThr
           << " r0Unbacked=" << r0Unbacked
           << " r0NmiUnb=" << r0NmiUnb
           << " r0IrpMask=" << r0IrpMask
           << " r0InlineMask=" << r0InlineMask
           << " r0RemThr=" << r0RemThr
           << " r0GameRwx=" << r0GameRwx
           << " r0Byovd=" << r0Byovd
           << " r0Dse=" << r0Dse
           << " r0KdDbg=" << r0KdDbg
           << " r0PcieDma=" << r0PcieDma
           << " r0HvCyc=" << r0HvCyc
           << " r0SelfTamp=" << r0SelfTamp
           << " r0FltBlock=" << r0FltBlock
           << " r0FltDrop=" << r0FltDrop
           << " r0HwTruth=" << r0HwTruth
           << " aimF=" << std::fixed << std::setprecision(3);
        for (size_t k = 0; k < 18; ++k) {
            if (k) hb << ",";
            hb << aimF[k];
        }
        int modStompNow = (antiSpoof.moduleStompTampered > 0 || (v5ModStomp && beatNum >= 2)) ? 1 : 0;
        int sleepObfNow = antiSpoof.sleepObfSuspects + ((v5SleepObf && beatNum >= 2) ? 2 : 0);
        int sprtMicroNow = (v5SprtSlowDrip && beatNum >= 1) ? 1 : 0;
        auto beatPhys = ExecuteActiveSiliconChallenge(physSeed, effDramHash, effNvmeCurve);
        std::string beatPhysResp = (v5PhysReplay && beatNum >= 2) ? "cached_stale_response_000" : beatPhys.responseHex;
        std::string nextChain = Sha256HexStr(curHashChain + "|" + std::to_string(seq) + "|" + beatVm.proofHex).substr(0, 32);
        std::string sentChain = (v5HashTamper && beatNum >= 2) ? "00001111222233334444555566667777" : nextChain;
        curHashChain = nextChain;

        hb
           << " modStomp=" << modStompNow
           << " sleepObf=" << sleepObfNow
           << " sprtMicro=" << sprtMicroNow
           << " physResp=" << SanitizeTok(beatPhysResp)
           << " hChain=" << sentChain
           << " mlProb=" << std::fixed << std::setprecision(3) << mlRes.rollingEmaProb
           << " mlBand=" << mlRes.band
           << " mlTop=" << SanitizeTok(mlRes.topFactors)
           << " holder=" << holder
           << " vmProof=" << beatVm.proofHex;

        std::string hbPayload = hb.str();
        if (!TcpSendLine(sock, hbPayload + " sig=" + HmacSha256HexStr(sessionMacKey, hbPayload))) break;

        std::string actLine;
        if (!TcpRecvLine(sock, actLine)) break;

        if (actLine.find("ACTION KICK_DISABLE_SPOOFER") != std::string::npos) {
            auto akv = ParseKvLine(actLine);
            std::string incId = akv["incidentId"].empty() ? "KRYINC-ML" : akv["incidentId"];
            std::string rsn   = akv["reason"].empty() ? mlRes.topFactors : akv["reason"];
            std::string receiptDir = !cfg.incidentLogDir.empty() ? cfg.incidentLogDir : (tracerDir + "_incidents");
            CreateDirectoryA(receiptDir.c_str(), nullptr);
            std::string receiptPath = receiptDir + "\\" + incId + ".json";
            std::ofstream rf(receiptPath, std::ios::trunc);
            if (rf.is_open()) {
                rf << "{\n"
                   << "  \"incidentId\": \"" << incId << "\",\n"
                   << "  \"account\": \"" << SanitizeTok(cfg.account) << "\",\n"
                   << "  \"verdict\": \"MIDMATCH_ML_DISABLE_SPOOFER (NO_BAN)\",\n"
                   << "  \"mlEmaProb\": " << std::fixed << std::setprecision(3) << mlRes.rollingEmaProb << ",\n"
                   << "  \"reasons\": \"" << rsn << "\"\n"
                   << "}\n";
            }
            std::cout << "[AGENT-LIVE] [ML-REALTIME] Beat #" << beatNum << " p_spoof=" << std::fixed << std::setprecision(3)
                      << mlRes.rollingEmaProb << " (" << mlRes.topFactors << ")\n";
            std::cout << "[AGENT-LIVE] Please disable your HWID spoofer. Runtime spoofing or hardware leakage was detected mid-session (NO BAN - no prior ban link proven).\n";
            std::cout << "[AGENT-LIVE] IncidentId=" << incId << " | AppealReceipt=" << receiptPath << "\n";
            std::cout.flush();
            if (gamePaired) {
                std::string bye;
                QueryGamePipe("KICK " + actLine, bye);
            }
            closesocket(sock);
            WSACleanup();
            return 5;
        }
        if (actLine.find("ACTION KICK_AND_BAN") != std::string::npos) {
            std::cout << "[AGENT-LIVE] [!!!] Beat #" << beatNum << " SERVER-VERIFIED BREACH -> " << actLine << "\n";
            auto bkv = ParseKvLine(actLine);
            if (!bkv["tracerIssue"].empty() && bkv["tracerIssue"] != "none") {
                int planted = PlantAllBanTracers(tracerDir, bkv["tracerIssue"]);
                std::cout << "[AGENT-LIVE] Planted " << planted << "/9 Self-Healing Post-Ban Tracers (DPAPI+DualADS+CredVault).\n";
            }
            std::cout.flush();
            if (gamePaired) {
                std::string bye;
                QueryGamePipe("KICK " + actLine, bye);
            }
            closesocket(sock);
            WSACleanup();
            return 3;
        }

        auto akv = ParseKvLine(actLine);
        if (akv["watchMode"] == "1" && !watchModeActive) {
            watchModeActive = true;
            std::cout << "[AGENT-LIVE] Server escalated session to ELEVATED SHADOW_WATCH (500ms frame-safe + throttled Nt*/USB interrogation)\n";
            std::cout.flush();
        }
        if (!akv["nextNonce"].empty() && !akv["nextVm"].empty()) {
            curNonce = std::strtoull(akv["nextNonce"].c_str(), nullptr, 16);
            curVm = HexToBytes(akv["nextVm"]);
        }
        if (!akv["nextPhysSeed"].empty()) {
            physSeed = std::strtoull(akv["nextPhysSeed"].c_str(), nullptr, 16);
        }
        if (akv["adaptiveHoney"] == "1") {
            std::cout << "[AGENT-LIVE] [SPRT-HONEYPOT] Server activated Adaptive Personal Hydra/Ghost Honeypot (LLR=" << akv["sprtLlr"] << ")\n";
            std::cout.flush();
        }
        if (beatNum <= 4 || (beatNum % 3) == 0 || beatVm.scrutinyHandles > 0) {
            std::cout << "[AGENT-LIVE] Beat #" << beatNum << " VERIFIED | Cap=" << curVm.size() << "B | 5L="
                      << beatVm.l0OpcodesRun << "/" << beatVm.l1OpcodesRun << "/" << beatVm.l2OpcodesRun
                      << "/" << beatVm.l3OpcodesRun << "/" << beatVm.l4OpcodesRun
                      << " | " << beatVm.mutationSignature << " | " << static_cast<int>(beatVm.execMicros) << "us"
                      << " | Trust=" << akv["trust"] << " (" << akv["tier"]
                      << (!akv["axes"].empty() ? (" H/K/E/B/N=" + akv["axes"]) : "") << ")"
                      << " | ML=" << (!akv["srvMlCls"].empty() ? (akv["srvMlEng"] + ":" + akv["srvMlCls"] + "@" + akv["srvMlProb"].substr(0, 6))
                                                               : (std::to_string(mlRes.rollingEmaProb).substr(0, 4) + "(" + mlRes.band + ")"))
                      << " | Allow=" << beatVm.allowlistedHandles << " Scrut=" << beatVm.scrutinyHandles
                      << " HighRisk=" << beatVm.foreignVmHandles << "\n";
            std::cout.flush();
        }
    }

    std::cout << "[AGENT-LIVE] Live session finished cleanly after " << beatNum << " verified beats.\n";
    closesocket(sock);
    WSACleanup();
    return 0;
}

} // namespace kry
