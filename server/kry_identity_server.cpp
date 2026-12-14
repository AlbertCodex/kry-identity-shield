#include "server_models.hpp"
#include "server_storage.hpp"
#include "server_telemetry.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

using namespace kry_srv;

int main(int argc, char** argv) {
    SetConsoleOutputCP(CP_UTF8);
    ServerContext srv;
    int& port                        = srv.port;
    int& mlSidecarPort               = srv.mlSidecarPort;
    std::string& dbPath              = srv.dbPath;
    std::string& incidentLogPath     = srv.incidentLogPath;
    std::string& adminToken          = srv.adminToken;
    std::string& privacySalt         = srv.privacySalt;
    std::string& tenantBioHashSecret = srv.tenantBioHashSecret;
    std::string& federatedOraclePath = srv.federatedOraclePath;
    uint64_t& ttlDays                = srv.ttlDays;
    uint64_t& cooldownDays           = srv.cooldownDays;
    uint32_t& pinnedBuildCrc         = srv.pinnedBuildCrc;
    bool& silentWaveMode             = srv.silentWaveMode;
    kry::AggressivenessPolicy& srvPolicy = srv.srvPolicy;
    bool resetDb = false;

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--port" && i + 1 < argc) port = std::atoi(argv[++i]);
        else if (a == "--ml-sidecar-port" && i + 1 < argc) mlSidecarPort = std::atoi(argv[++i]);
        else if (a == "--db" && i + 1 < argc) dbPath = argv[++i];
        else if (a == "--incident-log" && i + 1 < argc) incidentLogPath = argv[++i];
        else if (a == "--admin-token" && i + 1 < argc) adminToken = argv[++i];
        else if (a == "--tenant-salt" && i + 1 < argc) tenantBioHashSecret = argv[++i];
        else if (a == "--federated-oracle" && i + 1 < argc) federatedOraclePath = argv[++i];
        else if (a == "--ttl-days" && i + 1 < argc) ttlDays = std::strtoull(argv[++i], nullptr, 10);
        else if (a == "--hwid-ban-cooldown-days" && i + 1 < argc) cooldownDays = std::strtoull(argv[++i], nullptr, 10);
        else if (a == "--pin-crc" && i + 1 < argc) pinnedBuildCrc = static_cast<uint32_t>(std::stoul(argv[++i], nullptr, 16));
        else if (a == "--aggressiveness" && i + 1 < argc) srvPolicy = kry::MakePresetPolicy(kry::ParseAggressivenessLevel(argv[++i]));
        else if (a == "--policy-ini" && i + 1 < argc) kry::LoadPolicyFromIni(argv[++i], srvPolicy);
        else if (a == "--silent-wave-mode") silentWaveMode = true;
        else if (a == "--reset-db") resetDb = true;
    }

    if (incidentLogPath.empty()) incidentLogPath = dbPath + ".incidents.jsonl";
    srv.devLedgerPath = dbPath + ".devices.txt";
    srv.sprtPath = dbPath + ".sprt.txt";
    srv.dossierPath = dbPath + ".dossiers.jsonl";
    srv.humanPath = dbPath + ".humans.jsonl";
    std::string& devLedgerPath = srv.devLedgerPath;
    std::string& sprtPath = srv.sprtPath;
    std::string& dossierPath = srv.dossierPath;
    std::string& humanPath = srv.humanPath;
    if (resetDb) {
        std::ofstream f(dbPath, std::ios::trunc);
        f << "# KRY Persistent Salted Hardware Graph & Ban Database (No Raw PII Stored)\n";
        std::ofstream df(devLedgerPath, std::ios::trunc);
        df << "# KRY Global Per-Device Reputation Ledger (Code-Capable & Unique Hardware Trust Scores)\n";
        std::ofstream sf(sprtPath, std::ios::trunc);
        sf << "# KRY Persistent Bayesian SPRT Log-Likelihood Ratio Ledger\n";
        std::ofstream dsf(dossierPath, std::ios::trunc);
        std::ofstream hf(humanPath, std::ios::trunc);
    }

    const uint64_t nowInit = static_cast<uint64_t>(std::time(nullptr));
    int prunedOnBoot = 0, cooledDownOnBoot = 0;
    srv.db = LoadDb(dbPath, nowInit, ttlDays * 86400ULL, cooldownDays * 86400ULL, prunedOnBoot, cooledDownOnBoot);
    srv.devLedger = LoadDeviceLedger(devLedgerPath);
    srv.sprtLedger = LoadSprtLedger(sprtPath);
    auto& db = srv.db;
    auto& devLedger = srv.devLedger;
    auto& sprtLedger = srv.sprtLedger;
    auto& humanDb = srv.humanDb;
    if (prunedOnBoot > 0 || cooledDownOnBoot > 0) SaveDb(dbPath, db);

    auto& sessions = srv.sessions;
    uint32_t sessionCounter = 0;

    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 1;

    SOCKET listenSock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listenSock == INVALID_SOCKET) { WSACleanup(); return 1; }
    int opt = 1;
    setsockopt(listenSock, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&opt), sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<u_short>(port));
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

    if (bind(listenSock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR ||
        listen(listenSock, 16) == SOCKET_ERROR) {
        std::cerr << "[SERVER] bind/listen failed on 127.0.0.1:" << port << "\n";
        closesocket(listenSock);
        WSACleanup();
        return 1;
    }

    auto& mlSidecar = srv.mlSidecar;
    mlSidecar.port = mlSidecarPort;
    bool sidecarUp = mlSidecar.EnsureConnected();

    std::cout << "[SERVER] KRY Identity Shield Server v1.0 (UserMode-First | Policy=" << kry::AggressivenessName(srvPolicy.level)
              << " | ECDH-P256 + TPM-ECDSA + L3 + IP/Subnet + TTL=" << ttlDays
              << "d" << (cooldownDays > 0 ? (" | BanCooldown=" + std::to_string(cooldownDays) + "d") : "")
              << (mlSidecarPort > 0 ? (" | NeuralML=127.0.0.1:" + std::to_string(mlSidecarPort) + (sidecarUp ? "(CONNECTED)" : "(FALLBACK)")) : "")
              << ") on 127.0.0.1:" << port << " | DB=" << dbPath << " (" << db.size()
              << " records, pruned=" << prunedOnBoot << ", cooled=" << cooledDownOnBoot << ")\n";
    std::cout.flush();

    bool running = true;
    while (running) {
        sockaddr_in cliAddr{};
        int cliAddrLen = sizeof(cliAddr);
        SOCKET cli = accept(listenSock, reinterpret_cast<sockaddr*>(&cliAddr), &cliAddrLen);
        if (cli == INVALID_SOCKET) break;

        char ipBuf[64] = "127.0.0.1";
        inet_ntop(AF_INET, &cliAddr.sin_addr, ipBuf, sizeof(ipBuf));
        std::string peerIp(ipBuf);
        std::string peerSubnet = peerIp;
        auto lastDot = peerSubnet.rfind('.');
        if (lastDot != std::string::npos) peerSubnet = peerSubnet.substr(0, lastDot) + ".0/24";
        std::string peerSubnetHash = kry::PrivacyHashAnchor(privacySalt, "subnet24", peerSubnet);

        std::string line;
        while (RecvLine(cli, line)) {
            if (line.empty()) continue;
            std::istringstream iss(line);
            std::string cmd;
            iss >> cmd;

            if (cmd == "SHUTDOWN") {
                auto kv = ParseKv(line);
                if (!kry::ConstantTimeEqual(kv["token"], adminToken)) {
                    std::cout << "[SERVER] [!] Rejected UNAUTHORIZED SHUTDOWN attempt!\n";
                    std::cout.flush();
                    SendLine(cli, "ERR UNAUTHORIZED_SHUTDOWN");
                    continue;
                }
                SendLine(cli, "OK SHUTTING_DOWN");
                std::cout << "[SERVER] Authenticated admin shutdown.\n";
                std::cout.flush();
                running = false;
                break;
            } else if (cmd == "FLUSH_BAN_WAVE") {
                auto kv = ParseKv(line);
                if (!kry::ConstantTimeEqual(kv["token"], adminToken)) {
                    SendLine(cli, "ERR UNAUTHORIZED_WAVE_FLUSH");
                    continue;
                }
                int flushed = 0;
                for (auto& e : db) {
                    if (e.status == "WATCH_BAN_WAVE") {
                        e.status = "BANNED";
                        flushed++;
                    }
                }
                if (flushed > 0) SaveDb(dbPath, db);
                std::cout << "[SERVER] [WAVE] Executed Delayed Ban Wave -> promoted " << flushed
                          << " WATCH_BAN_WAVE account(s) to BANNED!\n";
                std::cout.flush();
                SendLine(cli, "OK WAVE_FLUSHED banned=" + std::to_string(flushed));
            } else if (cmd == "HELLO") {
                auto kv = ParseKv(line);
                std::string acc = kv["account"].empty() ? "unknown" : kv["account"];
                int consent = kv["consent"].empty() ? 0 : std::stoi(kv["consent"]);
                std::string clientEcdhPub = kv["ecdh"];
                if (consent != 1) {
                    SendLine(cli, "ERR CONSENT_REQUIRED");
                    continue;
                }
                if (clientEcdhPub.empty()) {
                    SendLine(cli, "ERR ECDH_REQUIRED");
                    continue;
                }

                kry::EcdhP256Session srvEcdh;
                if (!srvEcdh.Generate()) {
                    SendLine(cli, "ERR ECDH_GEN_FAIL");
                    continue;
                }
                std::string sharedHex = srvEcdh.DeriveMacKeyHex(clientEcdhPub);
                if (sharedHex.empty()) {
                    SendLine(cli, "ERR BAD_CLIENT_ECDH");
                    continue;
                }

                sessionCounter++;
                uint64_t nonce = (GetTickCount64() * 6364136223846793005ULL) ^ (0x517CC1B727220A95ULL + sessionCounter * 9973ULL);
                uint32_t rotMask = (sessionCounter * 17u) % 31u;
                auto spec = kry::BuildNested3LayerVmCapsuleWithSpec(nonce, rotMask);

                std::ostringstream nonceHex;
                nonceHex << std::hex << nonce;

                uint64_t physSeed = (nonce * 2862933555777941757ULL) ^ (0x9E3779B97F4A7C15ULL + sessionCounter * 31337ULL);
                std::ostringstream physHex;
                physHex << std::hex << physSeed;

                SessionState st;
                st.accountId = acc;
                st.remoteIp = peerIp;
                st.subnet24 = peerSubnet;
                st.subnetHash = peerSubnetHash;
                st.nonce = nonce;
                st.nonceHex = nonceHex.str();
                st.physSeed = physSeed;
                st.reflexSeed = physSeed ^ 0x5A5AA5A59E3779B9ULL;
                st.sprtLlr = sprtLedger.count(acc) ? sprtLedger[acc] : 0.0;
                st.adaptiveHoneypot = (st.sprtLlr >= 4.6);
                st.sessionMacKey = kry::HmacSha256HexStr(sharedHex, st.nonceHex);
                st.expectedSeq = 1;
                st.activeVmSpec = spec;
                sessions[acc] = st;

                std::cout << "[SERVER] HELLO account=" << acc << " | IP=" << peerIp << " (" << peerSubnet
                          << ") | ECDH-P256 | 3L VM (" << spec.capsuleBytes.size()
                          << "B) rotVec=V" << static_cast<int>(spec.rotatedVectorId)
                          << " | PhysSeed=0x" << physHex.str().substr(0, 8)
                          << " | SPRT_LLR=" << std::fixed << std::setprecision(2) << st.sprtLlr << "\n";
                std::cout.flush();

                std::ostringstream reflexHex;
                reflexHex << std::hex << std::setw(16) << std::setfill('0') << st.reflexSeed;
                SendLine(cli, "CHALLENGE nonce=" + st.nonceHex +
                              " ecdh=" + srvEcdh.pubBlobHex +
                              " vm=" + kry::VmBytesToHex(spec.capsuleBytes) +
                              " salt=" + privacySalt +
                              " physSeed=" + physHex.str() +
                              " reflexSeed=" + reflexHex.str() +
                              " rot=" + std::to_string(rotMask));
            } else if (cmd == "TELEMETRY") {
                HandleTelemetryCommand(srv, cli, line);
            } else if (cmd == "HEARTBEAT") {
                auto kv = ParseKv(line);
                std::string acc = kv["account"];
                if (!sessions.count(acc)) {
                    SendLine(cli, "ACTION KICK_AND_BAN reason=UNKNOWN_SESSION");
                    continue;
                }
                auto& st = sessions[acc];

                std::string payload;
                if (!VerifyLineHmac(line, st.sessionMacKey, payload)) {
                    SendLine(cli, "ACTION KICK_AND_BAN reason=BAD_HEARTBEAT_HMAC");
                    continue;
                }
                uint32_t seq = kv["seq"].empty() ? 0u : static_cast<uint32_t>(std::stoul(kv["seq"]));
                if (seq != st.expectedSeq) {
                    SendLine(cli, "ACTION KICK_AND_BAN reason=HEARTBEAT_REPLAY_SEQ");
                    continue;
                }
                st.expectedSeq++;

                std::string vmProof = kv["vmProof"];
                int gameAlive   = kv["gameAlive"].empty() ? 1 : std::stoi(kv["gameAlive"]);
                int scrutinyCnt = kv["scrutiny"].empty() ? 0 : std::stoi(kv["scrutiny"]);
                int sdkHvRisk   = kv["hvRisk"].empty() ? 0 : std::stoi(kv["hvRisk"]);
                int sdkIntegrity= kv["integrity"].empty() ? 0 : std::stoi(kv["integrity"]);
                int sdkVmt      = kv["vmt"].empty() ? 0 : std::stoi(kv["vmt"]);
                int sdkPrivExec = kv["privExec"].empty() ? 0 : std::stoi(kv["privExec"]);
                int sdkHoney    = kv["honey"].empty() ? 0 : std::stoi(kv["honey"]);
                int sdkInputAnom= kv["inputAnom"].empty() ? 0 : std::stoi(kv["inputAnom"]);
                int sdkOverlays = kv["overlays"].empty() ? 0 : std::stoi(kv["overlays"]);
                std::string holder = kv["holder"];
                std::string canaryState = kv["canary"];

                // Server-side independent real-time ML spoof & leak correlation
                int drvAdd   = kv["drvAdd"].empty() ? 0 : std::stoi(kv["drvAdd"]);
                int macShift = kv["macShift"].empty() ? 0 : std::stoi(kv["macShift"]);
                int hwShift  = kv["hwShift"].empty() ? 0 : std::stoi(kv["hwShift"]);
                int usbDelta = kv["usbDelta"].empty() ? 0 : std::stoi(kv["usbDelta"]);
                int clkDrift = kv["clkDrift"].empty() ? 0 : std::stoi(kv["clkDrift"]);
                int liveNtSplit = kv["ntSplit"].empty() ? 0 : std::stoi(kv["ntSplit"]);
                int wsTrapHit   = kv["wsTrap"].empty() ? 0 : std::stoi(kv["wsTrap"]);
                int unbackedThr = kv["unbackedThr"].empty() ? 0 : std::stoi(kv["unbackedThr"]);
                int ghostHit    = kv["ghostHit"].empty() ? 0 : std::stoi(kv["ghostHit"]);
                // Ring-0 Kernel X-Ray v2.2 heartbeat signals
                int r0Conn      = kv["r0Conn"].empty() ? 0 : std::stoi(kv["r0Conn"]);
                int r0ObStrip   = kv["r0ObStrip"].empty() ? 0 : std::stoi(kv["r0ObStrip"]);
                int r0ObThr     = kv["r0ObThr"].empty() ? 0 : std::stoi(kv["r0ObThr"]);
                int r0Unbacked  = kv["r0Unbacked"].empty() ? 0 : std::stoi(kv["r0Unbacked"]);
                int r0NmiUnb    = kv["r0NmiUnb"].empty() ? 0 : std::stoi(kv["r0NmiUnb"]);
                int r0IrpMask   = kv["r0IrpMask"].empty() ? 0 : std::stoi(kv["r0IrpMask"]);
                int r0InlineMask= kv["r0InlineMask"].empty() ? 0 : std::stoi(kv["r0InlineMask"]);
                int r0RemThr    = kv["r0RemThr"].empty() ? 0 : std::stoi(kv["r0RemThr"]);
                int r0GameRwx   = kv["r0GameRwx"].empty() ? 0 : std::stoi(kv["r0GameRwx"]);
                int r0Byovd     = kv["r0Byovd"].empty() ? 0 : std::stoi(kv["r0Byovd"]);
                int r0Dse       = kv["r0Dse"].empty() ? 0 : std::stoi(kv["r0Dse"]);
                int r0KdDbg     = kv["r0KdDbg"].empty() ? 0 : std::stoi(kv["r0KdDbg"]);
                int r0PcieDma   = kv["r0PcieDma"].empty() ? 0 : std::stoi(kv["r0PcieDma"]);
                int r0HvCyc     = kv["r0HvCyc"].empty() ? 0 : std::stoi(kv["r0HvCyc"]);
                int r0SelfTamp  = kv["r0SelfTamp"].empty() ? 0 : std::stoi(kv["r0SelfTamp"]);
                int r0FltBlock  = kv["r0FltBlock"].empty() ? 0 : std::stoi(kv["r0FltBlock"]);
                int r0FltDrop   = kv["r0FltDrop"].empty() ? 0 : std::stoi(kv["r0FltDrop"]);
                int r0HwTruth   = kv["r0HwTruth"].empty() ? 0 : std::stoi(kv["r0HwTruth"]);
                // User-First 3.0 Pure Ring-3 X-Ray heartbeat signals
                int uf30Etw     = kv["uf30Etw"].empty() ? 0 : std::stoi(kv["uf30Etw"]);
                double uf30Gpu  = kv["uf30Gpu"].empty() ? 0.0 : std::stod(kv["uf30Gpu"]);
                int uf30HidCom  = kv["uf30HidCom"].empty() ? 0 : std::stoi(kv["uf30HidCom"]);
                int uf30Rop     = kv["uf30Rop"].empty() ? 0 : std::stoi(kv["uf30Rop"]);
                int uf30Hydra   = kv["uf30Hydra"].empty() ? 0 : std::stoi(kv["uf30Hydra"]);
                int uf30Fossil  = kv["uf30Fossil"].empty() ? 0 : std::stoi(kv["uf30Fossil"]);
                int uf30OodSim  = kv["uf30OodSim"].empty() ? 0 : std::stoi(kv["uf30OodSim"]);
                // Anti-Spoofing 5.0 Heartbeat Pillars: HashChain + Active Silicon Challenge + ModuleStomp + SleepObf + Bayesian SPRT
                int v5ModStomp  = kv["modStomp"].empty() ? 0 : std::stoi(kv["modStomp"]);
                int v5SleepObf  = kv["sleepObf"].empty() ? 0 : std::stoi(kv["sleepObf"]);
                int v5SprtMicro = kv["sprtMicro"].empty() ? 0 : std::stoi(kv["sprtMicro"]);
                bool beatHashChainOk = true;
                if (!kv["hChain"].empty()) {
                    std::string expNextChain = kry::Sha256HexStr(st.expectedHashChain + "|" + std::to_string(seq) + "|" + vmProof).substr(0, 32);
                    beatHashChainOk = kry::ConstantTimeEqual(kv["hChain"], expNextChain);
                    if (beatHashChainOk) st.expectedHashChain = expNextChain;
                }
                bool beatPhysOk = true;
                if (!kv["physResp"].empty() && kv["physResp"] != "none") {
                    std::string expBeatPhys = ComputeExpectedActivePhysResp(st.physSeed, st.lastHw.dramHash, st.lastHw.nvmeCurve);
                    beatPhysOk = kry::ConstantTimeEqual(kv["physResp"], expBeatPhys);
                }
                if (v5SprtMicro > 0) {
                    st.sprtLlr = (std::min)(12.0, st.sprtLlr + 1.8);
                    sprtLedger[acc] = st.sprtLlr;
                    SaveSprtLedger(sprtPath, sprtLedger);
                    if (st.sprtLlr >= 4.6 && !st.adaptiveHoneypot) {
                        st.adaptiveHoneypot = true;
                        std::cout << "[SERVER] [SPRT-BAYES-5.0] acc=" << acc << " LLR=" << std::fixed << std::setprecision(2)
                                  << st.sprtLlr << " (>=4.6, p>0.99) -> ACTIVATING ADAPTIVE PERSONAL HONEYPOTS (NO FALSE BAN!)\n";
                        std::cout.flush();
                    }
                }

                // Continuous Real-Time Mid-Match Hardware Re-Identification (persistent runtime correlation against spoofers)
                int reidLeak = kv["reidLeak"].empty() ? 0 : std::stoi(kv["reidLeak"]);
                bool midMatchReIdConfirmed = false;
                std::string midMatchReIdReason;
                std::string midMatchReIdOrigin;
                if (reidLeak > 0) {
                    if (!kv["leakPcie"].empty() && kv["leakPcie"] != "none") st.lastHw.pcieTopoHash = kv["leakPcie"];
                    if (!kv["leakHid"].empty() && kv["leakHid"] != "none")   st.lastHw.hidFleetHash = kv["leakHid"];
                    if (!kv["leakPuf4"].empty() && kv["leakPuf4"] != "none") st.lastHw.siliconPufHash = kv["leakPuf4"];
                    if (!kv["leakAcpi"].empty() && kv["leakAcpi"] != "none") st.lastHw.acpiTableDirHash = kv["leakAcpi"];
                    if (!kv["leakAud"].empty() && kv["leakAud"] != "none")   st.lastHw.audioHardwareHash = kv["leakAud"];
                    if (!kv["leakGpuSkew"].empty() && kv["leakGpuSkew"] != "none") st.lastHw.gpuSkewHash = kv["leakGpuSkew"];
                    if (!kv["leakGpuCurve"].empty() && kv["leakGpuCurve"] != "none") st.lastHw.gpuCurveHash = kv["leakGpuCurve"];
                    if (!kv["leakGpuPpm"].empty()) st.lastHw.gpuPpm = std::stod(kv["leakGpuPpm"]);
                    if (!kv["leakAudPpm"].empty()) st.lastHw.audPpm = std::stod(kv["leakAudPpm"]);
                    if (!kv["leakVbPpm"].empty())  st.lastHw.vbPpm  = std::stod(kv["leakVbPpm"]);
                    if (!kv["leakSmtNs"].empty())  st.lastHw.smtNs  = std::stod(kv["leakSmtNs"]);
                    if (!kv["leakCcdNs"].empty())  st.lastHw.ccdNs  = std::stod(kv["leakCcdNs"]);
                    if (!kv["leakPcieCnt"].empty() && std::stoi(kv["leakPcieCnt"]) > 0) st.lastHw.pcieCnt = std::stoi(kv["leakPcieCnt"]);
                    if (!kv["leakAcpiBytes"].empty() && std::stoul(kv["leakAcpiBytes"]) > 0) st.lastHw.acpiBytes = static_cast<uint32_t>(std::stoul(kv["leakAcpiBytes"]));
                    if (!kv["leakHidCnt"].empty() && std::stoi(kv["leakHidCnt"]) > 0) st.lastHw.hidCnt = std::stoi(kv["leakHidCnt"]);
                    if (!kv["leakAudCnt"].empty() && std::stoi(kv["leakAudCnt"]) > 0) st.lastHw.audCnt = std::stoi(kv["leakAudCnt"]);
                    if (!kv["leakRamMb"].empty() && std::strtoull(kv["leakRamMb"].c_str(), nullptr, 10) > 0) st.lastHw.ramMb = std::strtoull(kv["leakRamMb"].c_str(), nullptr, 10);
                    if (!kv["leakDiskGb"].empty() && std::strtoull(kv["leakDiskGb"].c_str(), nullptr, 10) > 0) st.lastHw.diskGb = std::strtoull(kv["leakDiskGb"].c_str(), nullptr, 10);
                }
                if ((reidLeak > 0 || hwShift > 0 || macShift > 0) && mlSidecarPort > 0) {
                    auto liveDevAud = AuditDeviceLedgerOverlap(devLedger, st.lastHw.devLedgerTokens);
                    double bestMidP = 0.0;
                    std::string bestMidCls, bestMidAcc, bestMidEvid;
                    for (const auto& b : db) {
                        if (b.status != "BANNED" || b.accountId == acc) continue;
                        auto pvec = BuildReIdPairVector(st.lastHw, b, liveDevAud.taintedCodeCap + (reidLeak ? 3 : 0), liveDevAud.taintedTotal + (reidLeak ? 4 : 0));
                        auto rr = mlSidecar.InferReId(acc + "_mid_" + b.accountId, pvec);
                        if (rr.ok && rr.prob > bestMidP) {
                            bestMidP = rr.prob;
                            bestMidCls = rr.clsName;
                            bestMidAcc = b.accountId;
                            bestMidEvid = rr.topPairs;
                        }
                    }
                    if (bestMidP >= 0.90 && !bestMidAcc.empty()) {
                        midMatchReIdConfirmed = true;
                        midMatchReIdOrigin = bestMidAcc;
                        midMatchReIdReason = "MIDMATCH_REALTIME_SIAMESE_REID(" + bestMidCls + ",p=" +
                                             std::to_string(bestMidP).substr(0, 6) + ",linked=" + bestMidAcc +
                                             ",evid=" + bestMidEvid + ")";
                        std::cout << "[SERVER] [!!!] REALTIME MID-MATCH SIAMESE RE-ID CATCH acc=" << acc
                                  << " -> linkedTo=" << bestMidAcc << " p_same=" << std::fixed << std::setprecision(4)
                                  << bestMidP << " cls=" << bestMidCls << " evidence=" << bestMidEvid << "\n";
                        std::cout.flush();
                    }
                }
                std::string aimFStr = kv["aimF"];

                kry::SpoofMlFeatures mlF;
                mlF.tpmResetOrUnpinned   = (st.lastHw.tpmResetCount > 0) ? 1.0 : (st.lastHw.ekCertPinned ? 0.0 : 0.35);
                mlF.bootOrAcpiLeak       = st.bootLeaks ? 1.0 : 0.0;
                mlF.cleanerOrTimeline    = st.cleanerLeak ? 1.0 : 0.0;
                mlF.byovdOrKernelTrace   = (st.legacyDrvCount > 0) ? 1.0 : 0.0;
                mlF.fuzzySiliconEcho     = (std::min)(1.0, static_cast<double>(st.bestFuzzyScore) / 100.0);
                mlF.midMatchDriverLoaded = (drvAdd > 0) ? 1.0 : 0.0;
                mlF.midMatchHwOrWmiDrift = (hwShift > 0 || liveNtSplit > 0) ? 1.0 : 0.0;
                mlF.midMatchMacOrArpShift= (macShift > 0) ? 1.0 : 0.0;
                mlF.midMatchUsbHotplug   = (usbDelta > 0) ? 1.0 : 0.0;
                mlF.midMatchClockOrExec  = (clkDrift > 0 || sdkPrivExec > 0) ? 1.0 : 0.0;
                auto mlRes = st.mlScorer.Evaluate(mlF);
                std::string mlEngineTag = "BUILTIN_LOGISTIC";
                std::string mlPredClass = "RULE_CORRELATOR";
                NeuralSidecarResult aimNn;
                double mlOodEnergy = 0.0;
                std::string mlOodPairs = "none";
                if (mlSidecarPort > 0) {
                    // Parse aimF first so we can feed AimGuard kinematics into the 72-channel Cross-Modal Foundation model!
                    std::array<float, 18> af{};
                    size_t aimIdx = 0;
                    if (!aimFStr.empty() && aimFStr != "none") {
                        std::istringstream as(aimFStr);
                        std::string tok;
                        while (std::getline(as, tok, ',') && aimIdx < 18) {
                            try { af[aimIdx] = std::stof(tok); } catch (...) { af[aimIdx] = 0.0f; }
                            aimIdx++;
                        }
                        if (aimIdx == 18) {
                            af[15] = (wsTrapHit > 0 || sdkOverlays > 0 || uf30Hydra > 0) ? 1.0f : af[15];
                            af[16] = (std::min)(1.0f, static_cast<float>((std::max)(0, 100 - st.liveTrustScore)) / 100.0f);
                            aimNn = mlSidecar.InferAim(acc, (seq == 2), af);
                            if (aimNn.ok) {
                                if (aimNn.prob >= 0.82) st.aimHighStreak++;
                                else if (st.aimHighStreak > 0) st.aimHighStreak--;
                                if (aimNn.prob >= 0.45 || seq <= 2) {
                                    std::cout << "[SERVER] [AIMGUARD-V4] acc=" << acc << " beat=" << seq
                                              << " p_aim=" << std::fixed << std::setprecision(4) << aimNn.prob
                                              << " cls=" << aimNn.clsName << " streak=" << st.aimHighStreak
                                              << " (" << std::setprecision(2) << aimNn.latencyMs << "ms)\n";
                                    std::cout.flush();
                                }
                            }
                        }
                    }

                    auto f72 = st.baseFeat72;
                    f72[16] = (drvAdd > 0) ? 1.0f : 0.0f;
                    f72[17] = (hwShift > 0) ? 1.0f : 0.0f;
                    f72[18] = (macShift > 0) ? 1.0f : 0.0f;
                    f72[19] = (usbDelta > 0) ? 1.0f : 0.0f;
                    f72[20] = (clkDrift > 0 || uf30OodSim > 0) ? 0.45f : 0.004f;
                    f72[21] = (clkDrift > 0 || uf30OodSim > 0) ? 0.65f : 0.06f;
                    f72[25] = (sdkPrivExec > 0 || sdkIntegrity > 0 || sdkVmt > 0) ? 0.85f : 0.0f;
                    f72[26] = (sdkInputAnom > 0 || (aimNn.ok && aimNn.prob >= 0.60)) ? 0.85f : 0.0f;
                    f72[27] = (std::min)(1.0f, static_cast<float>((std::max)(0, 100 - st.liveTrustScore)) / 100.0f);
                    f72[28] = (liveNtSplit > 0 || st.ntSplit) ? 1.0f : 0.0f;
                    f72[34] = st.quarantinedTier2 ? 1.0f : 0.0f;
                    f72[35] = (std::min)(1.0f, static_cast<float>((std::max)(0, 100 - st.liveTrustScore)) / 100.0f);
                    f72[36] = (wsTrapHit > 0 || uf30Hydra > 0) ? 1.0f : 0.0f;
                    f72[37] = (unbackedThr > 0) ? 1.0f : 0.0f;
                    f72[38] = (sdkIntegrity > 0) ? 1.0f : 0.0f;
                    f72[41] = (sdkOverlays > 0) ? 0.85f : 0.0f;
                    // Channels 42..59: Ring-0 X-Ray + Cross-Modal Fusion
                    int anyHookMask = (r0IrpMask | r0InlineMask);
                    f72[42] = (r0Conn > 0) ? 1.0f : 0.0f;
                    f72[43] = (std::min)(1.0f, static_cast<float>(r0ObStrip + r0ObThr * 2) / 10.0f);
                    f72[44] = (r0Unbacked > 0 || r0NmiUnb > 0) ? 1.0f : 0.0f;
                    f72[45] = ((anyHookMask & (KRY_IRP_HOOK_DISK | KRY_IRP_HOOK_STORPORT | KRY_IRP_HOOK_STORNVME)) != 0) ? 1.0f : 0.0f;
                    f72[46] = ((anyHookMask & (KRY_IRP_HOOK_NDIS | KRY_IRP_HOOK_NSIPROXY)) != 0) ? 1.0f : 0.0f;
                    f72[47] = ((anyHookMask & KRY_IRP_HOOK_TPM) != 0) ? 1.0f : 0.0f;
                    f72[48] = ((anyHookMask & (KRY_IRP_HOOK_MOUCLASS | KRY_IRP_HOOK_KBDCLASS | KRY_IRP_HOOK_PCI)) != 0) ? 1.0f : 0.0f;
                    f72[49] = (r0RemThr > 0 || r0ObThr >= 3 || r0GameRwx >= 2) ? 1.0f : 0.0f;
                    f72[50] = (r0Byovd > 0) ? 1.0f : 0.0f;
                    f72[51] = (r0Dse > 0 || r0KdDbg > 0 || r0SelfTamp > 0) ? 1.0f : 0.0f;
                    f72[52] = ((r0PcieDma & (KRY_DMA_FPGA_VENDOR_FOUND | KRY_DMA_UNVERIFIED_BUSMSTR)) != 0) ? 1.0f : 0.0f;
                    f72[53] = (r0HvCyc > 0) ? (std::min)(1.0f, static_cast<float>(r0HvCyc) / 4000.0f) : 0.05f;
                    f72[54] = (r0Unbacked > 0 || r0NmiUnb > 0 || anyHookMask != 0 || r0SelfTamp > 0 || r0FltBlock > 0 || r0HwTruth > 0) ? 1.0f : 0.0f;
                    f72[55] = (r0Conn > 0 && r0ObStrip <= 1 && r0ObThr == 0 && r0Unbacked == 0 && r0NmiUnb == 0 && anyHookMask == 0 && r0FltBlock == 0 && r0HwTruth == 0) ? 0.50f : 0.0f;
                    f72[56] = (ghostHit > 0) ? 1.0f : 0.0f;
                    f72[57] = aimNn.ok ? static_cast<float>(aimNn.prob) : ((sdkInputAnom > 0) ? 0.80f : 0.05f);
                    f72[58] = (std::min)(1.0f, static_cast<float>((std::max)(0, 100 - st.liveTrustScore)) / 100.0f);
                    f72[59] = (r0Conn > 0 && r0Byovd > 0 && r0Unbacked == 0 && r0NmiUnb == 0 && anyHookMask == 0) ? 0.85f : 0.0f;
                    // Channels 60..71: User-First 3.0 Pure Ring-3 X-Ray + Cross-Feature OOD Channels
                    f72[60] = (uf30Etw > 0) ? 1.0f : 0.0f;
                    f72[61] = (std::min)(1.0f, static_cast<float>(uf30Gpu / 50.0));
                    f72[62] = (std::min)(1.0f, static_cast<float>(uf30HidCom) / 2.0f);
                    f72[63] = (uf30Rop > 0) ? 1.0f : 0.0f;
                    f72[64] = (uf30Hydra > 0) ? 1.0f : 0.0f;
                    if (uf30Fossil > 0) { f72[67] = 0.85f; f72[68] = 1.0f; }
                    f72[70] = (uf30OodSim > 0) ? 0.92f : ((hwShift > 0 || macShift > 0) ? 0.55f : 0.0f);
                    f72[71] = (uf30Gpu >= 18.0 && (aimNn.ok ? aimNn.prob >= 0.45 : (aimIdx == 18 && af[13] >= 0.55f))) ? 1.0f : 0.0f;

                    auto nn = mlSidecar.Infer(acc, false, f72);
                    if (nn.ok) {
                        mlEngineTag = "FOUNDATION_V6_24M";
                        mlPredClass = nn.clsName;
                        mlOodEnergy = nn.oodEnergy;
                        mlOodPairs  = nn.topPairs;
                        mlRes.rollingEmaProb = nn.prob;
                        mlRes.band = nn.band;
                        mlRes.topFactors = "NN24M:" + nn.clsName + "(ood=" + std::to_string(nn.oodEnergy).substr(0, 4) + ")";
                    }
                }

                // Dynamic Real-Time 5-Axis Trust Score Evaluation every heartbeat (cross-modal Spoof + AimGuard fusion!)
                kry::RealtimeBeatSignal bSig;
                bSig.ntApiSplit      = (liveNtSplit > 0);
                bSig.hiveGenealogy   = st.hiveAnom && (seq <= 2);
                bSig.driversAdded    = drvAdd;
                bSig.macOrGwChanged  = macShift;
                bSig.hwWmiChanged    = hwShift;
                bSig.usbDelta        = usbDelta;
                bSig.clkDrift        = clkDrift;
                bSig.scrutinyHandles = scrutinyCnt;
                bSig.sdkPrivExec     = sdkPrivExec;
                bSig.sdkInputAnom    = sdkInputAnom + (aimNn.ok && aimNn.prob >= 0.65 ? 1 : 0);
                bSig.sdkOverlays     = sdkOverlays;
                bSig.mlSpoofProb     = (std::max)(mlRes.rollingEmaProb, aimNn.ok ? aimNn.prob : 0.0);
                bSig.vpnActive       = st.vpnActive;
                bSig.subnetBans      = st.subnetBans;
                bSig.r0ObStripped      = r0ObStrip;
                bSig.r0ObThreadStripped= r0ObThr;
                bSig.r0UnbackedThreads = r0Unbacked;
                bSig.r0NmiUnbackedRip  = r0NmiUnb;
                bSig.r0IrpHooked       = (r0IrpMask != 0) ? 1 : 0;
                bSig.r0InlineDetour    = (r0InlineMask != 0) ? 1 : 0;
                bSig.r0RemoteThreads   = r0RemThr;
                bSig.r0GameRwx         = r0GameRwx;
                bSig.r0ByovdLoads      = r0Byovd;
                bSig.r0DseTamper       = r0Dse;
                bSig.r0KdDebugger      = r0KdDbg;
                bSig.r0PcieDmaRisk     = ((r0PcieDma & (KRY_DMA_FPGA_VENDOR_FOUND | KRY_DMA_UNVERIFIED_BUSMSTR)) != 0) ? 1 : 0;
                bSig.r0HvCycles        = r0HvCyc;
                bSig.r0SelfTamper      = r0SelfTamp;
                bSig.r0FltBlocked      = r0FltBlock;
                bSig.r0FltDrop         = r0FltDrop;
                bSig.r0HwTruthMismatch = r0HwTruth;
                bSig.uf30EtwBlinded    = uf30Etw;
                bSig.uf30HydraHits     = uf30Hydra;
                bSig.uf30RopViolations = uf30Rop;
                bSig.uf30ExtGpuUtil    = uf30Gpu;
                bSig.uf30HidComBridge  = uf30HidCom;
                bSig.uf30FossilWiped   = uf30Fossil;
                bSig.mlOodEnergy       = mlOodEnergy;
                auto dynSnap = st.trustTracker.Step(bSig);
                st.liveTrustScore = dynSnap.totalTrust;
                if (dynSnap.dynamicTier != "TIER-1_TRUSTED") {
                    st.quarantinedTier2 = true;
                }

                if (mlOodEnergy >= 0.72) {
                    st.quarantinedTier2 = true;
                    std::cout << "[SERVER] [FOUNDATION-OOD-SURPRISE] acc=" << acc << " beat=" << seq
                              << " ood=" << std::fixed << std::setprecision(3) << mlOodEnergy
                              << " p_sup=" << mlRes.rollingEmaProb << " cls=" << mlPredClass
                              << " topPairs=" << mlOodPairs << " -> SHADOW_WATCH (NO FALSE BAN!)\n";
                    std::cout.flush();
                }

                if (mlRes.band == "ML_SHADOW_WATCH") {
                    st.liveTrustScore = (std::min)(st.liveTrustScore, 62);
                    st.quarantinedTier2 = true;
                    std::cout << "[SERVER] [ML-SHADOW-WATCH] account=" << acc
                              << " p_ema=" << std::fixed << std::setprecision(3) << mlRes.rollingEmaProb
                              << " dynTrust=" << st.liveTrustScore << " (" << dynSnap.dynamicTier
                              << ", low=" << dynSnap.lowestCategory << ") factors=" << mlRes.topFactors << "\n";
                    std::cout.flush();
                }

                if (dynSnap.trustVelocity != 0.0 || dynSnap.dynamicTier != "TIER-1_TRUSTED") {
                    std::cout << "[SERVER] [DYN-TRUST] acc=" << acc << " beat=" << seq
                              << " total=" << dynSnap.totalTrust << "/100 (vel=" << (dynSnap.trustVelocity >= 0 ? "+" : "")
                              << static_cast<int>(dynSnap.trustVelocity) << ") tier=" << dynSnap.dynamicTier
                              << " low=" << dynSnap.lowestCategory
                              << " [HW=" << dynSnap.hwScore << " KRN=" << dynSnap.kernelScore
                              << " ENV=" << dynSnap.envScore << " BEH=" << dynSnap.behaviorScore
                              << " NET=" << dynSnap.networkScore << "]\n";
                    std::cout.flush();
                }

                std::string expGameTok = MakeExpectedGameToken(st.nonce, st.pairedGamePid);
                std::string expVecVal = st.saltedVectors[st.activeVmSpec.rotatedVectorId];
                std::string expTranscript = kry::BuildExpectedCleanVmTranscript(
                    st.activeVmSpec, st.pinnedSelfCrc, st.lastHw.tpmResetCount,
                    st.lastHw.tpmEkHash.substr(0, (std::min<size_t>)(12, st.lastHw.tpmEkHash.size())),
                    expGameTok,
                    expVecVal.substr(0, (std::min<size_t>)(12, expVecVal.size())));
                std::string expectedCleanProof = kry::Sha256HexStr(expTranscript);
                bool proofVerified = kry::ConstantTimeEqual(vmProof, expectedCleanProof);

                bool r0VadBreach = (r0GameRwx >= 3 || (r0GameRwx > 0 && (r0ObStrip > 0 || r0ObThr > 0 || r0RemThr > 0)));
                bool v5HardBreach = (!beatHashChainOk || !beatPhysOk || v5ModStomp > 0 || v5SleepObf > 0);
                bool uf30HardBreach = (uf30Etw > 0 || uf30Hydra > 0 || uf30Rop > 0);
                bool r0HardBreach = (r0NmiUnb > 0 || r0Unbacked > 0 || r0IrpMask != 0 || r0InlineMask != 0 ||
                                     r0RemThr > 0 || r0ObThr >= 3 || r0ObStrip >= 5 || r0HvCyc >= 1800 ||
                                     r0SelfTamp > 0 || r0VadBreach || r0FltBlock > 0 || r0HwTruth > 0);
                if (!proofVerified || gameAlive == 0 || sdkHvRisk >= 35 || sdkIntegrity > 0 || sdkVmt > 0 ||
                    sdkHoney > 0 || wsTrapHit > 0 || unbackedThr > 0 || ghostHit > 0 || r0HardBreach || uf30HardBreach || v5HardBreach || midMatchReIdConfirmed) {
                    std::string reason;
                    if (gameAlive == 0) reason = "GAME_PIPE_LOST";
                    else if (!beatHashChainOk) reason = "HEARTBEAT_HASHCHAIN_BROKEN_DROPPED_TICK";
                    else if (!beatPhysOk) reason = "MIDMATCH_ACTIVE_SILICON_CHALLENGE_REPLAY";
                    else if (v5ModStomp > 0) reason = "R3_MODULE_STOMPING_DLL_HOLLOW";
                    else if (v5SleepObf > 0) reason = "R3_SLEEP_OBFUSCATION_EKKO_FOLIAGE";
                    else if (midMatchReIdConfirmed) reason = midMatchReIdReason;
                    else if (uf30Hydra > 0) reason = "R3_HYDRA_WORKINGSET_MINEFIELD_READ";
                    else if (uf30Etw > 0) reason = "R3_ETW_EVENTWRITE_BLINDING_PATCH";
                    else if (uf30Rop > 0) reason = "R3_ANTI_ROP_RETURN_SPOOF_VIOLATION";
                    else if (r0NmiUnb > 0) reason = "R0_NMI_UNBACKED_KERNEL_RIP";
                    else if (r0SelfTamp > 0) reason = "R0_KERNEL_SELF_TAMPER";
                    else if (r0FltBlock > 0) reason = "R0_MINIFILTER_FILE_TAMPER";
                    else if (r0HwTruth > 0) reason = "R0_VS_R3_FIRMWARE_HOOK_MISMATCH";
                    else if (r0Unbacked > 0) reason = "R0_UNBACKED_BIGPOOL_SYS_THREAD";
                    else if (r0InlineMask != 0) reason = "R0_INLINE_DETOUR_HOOK(" + kry::FormatIrpHookMask(static_cast<uint32_t>(r0InlineMask)) + ")";
                    else if (r0IrpMask != 0) reason = "R0_IRP_DISPATCH_HOOK(" + kry::FormatIrpHookMask(static_cast<uint32_t>(r0IrpMask)) + ")";
                    else if (r0RemThr > 0) reason = "R0_REMOTE_THREAD_INJECTION";
                    else if (r0ObThr >= 3) reason = "R0_THREAD_HIJACK_OB_ASSAULT";
                    else if (r0VadBreach) reason = "R0_GAME_VAD_MANUAL_MAP_SHELLCODE";
                    else if (r0ObStrip >= 5) reason = "R0_PERSISTENT_OB_VM_HANDLE_ASSAULT";
                    else if (r0HvCyc >= 1800) reason = "R0_HV_VMEXIT_LATENCY_SPIKE(" + std::to_string(r0HvCyc) + "cyc)";
                    else if (wsTrapHit > 0) reason = "SILENT_WORKINGSET_TRAP_PAGE_READ";
                    else if (unbackedThr > 0) reason = "UNBACKED_THREAD_MANUAL_MAP_SHELLCODE";
                    else if (ghostHit > 0) reason = "INVISIBLE_GHOST_ENTITY_WH_AIM_BREACH";
                    else if (sdkHoney > 0) reason = "SDK_HONEY_ENTITY_TRIPPED";
                    else if (sdkVmt > 0) reason = "SDK_VMT_HIJACK_DETECTED";
                    else if (sdkIntegrity > 0) reason = "SDK_MODULE_INTEGRITY_PATCHED";
                    else if (sdkHvRisk >= 35) reason = "SDK_ROGUE_HYPERVISOR_RING_MINUS_1";
                    else if (canaryState == "TRIPPED") reason = "GAME_CANARY_MEMORY_READ_TRIPPED";
                    else if (!holder.empty() && holder != "none") reason = "VM_PROOF_BREACH_HIGH_RISK_HANDLE:" + holder;
                    else reason = "VM_PROOF_MISMATCH_TAMPER_OR_ROTATED_PROBE";

                    auto rec = st.lastHw;
                    rec.accountId = acc;
                    std::string originTarget = midMatchReIdConfirmed ? midMatchReIdOrigin : acc;
                    int cascaded = CascadeBanAndResetCooldown(db, devLedger, dbPath, devLedgerPath, rec, originTarget, reason, cooldownDays);
                    std::string trIssue = MakeSignedBanTracer(originTarget, privacySalt);
                    std::cout << "[SERVER] [!!!] LIVE VERIFIED BREACH account=" << acc
                              << " -> CASCADE SALTED BAN (" << reason << ", cascaded=" << cascaded
                              << ", DEVICE_LEDGER_TAINTED, COOLDOWN_RESET_DAY0)\n";
                    std::cout.flush();
                    SendLine(cli, "ACTION KICK_AND_BAN reason=" + reason + " tracerIssue=" + trIssue);
                } else if (mlRes.band == "ML_KICK_SPOOFER" || (aimNn.ok && aimNn.prob >= 0.85 && st.aimHighStreak >= 2)) {
                    if (aimNn.ok && aimNn.prob >= 0.85 && st.aimHighStreak >= 2) {
                        mlRes.topFactors = "AIMGUARD_V4:" + aimNn.clsName + "(p=" + std::to_string(aimNn.prob).substr(0, 5) + ")";
                    }
                    if (st.fuzzyLinked) {
                        std::string bAcc = st.linkedBanAcc.empty() ? acc : st.linkedBanAcc;
                        auto rec = st.lastHw;
                        rec.accountId = acc;
                        rec.seenEpoch = static_cast<uint64_t>(std::time(nullptr));
                        rec.status = "BANNED";
                        rec.banReason = "ML_REALTIME_SPOOFER_LINKED(" + mlRes.topFactors + ",linked=" + bAcc + ")";
                        UpsertRecord(db, rec);
                        SaveDb(dbPath, db);
                        std::string trIssue = MakeSignedBanTracer(bAcc, privacySalt);
                        std::cout << "[SERVER] [!!!] ML REALTIME SPOOFER + BAN LINK account=" << acc
                                  << " p=" << std::fixed << std::setprecision(3) << mlRes.rollingEmaProb
                                  << " linked=" << bAcc << " factors=" << mlRes.topFactors << "\n";
                        std::cout.flush();
                        SendLine(cli, "ACTION KICK_AND_BAN reason=" + rec.banReason + " tracerIssue=" + trIssue);
                    } else {
                        auto rec = st.lastHw;
                        rec.accountId = acc;
                        rec.seenEpoch = static_cast<uint64_t>(std::time(nullptr));
                        rec.status = "GATE_SPOOFER_WARNING";
                        rec.banReason = "ML_MIDMATCH_SPOOFER(" + mlRes.topFactors + ")";
                        UpsertRecord(db, rec);
                        SaveDb(dbPath, db);
                        std::string incId = AppendSpoofIncidentLog(
                            incidentLogPath, privacySalt, "ML_MIDMATCH_DISABLE_SPOOFER_NO_BAN", acc,
                            "MIDMATCH_RUNTIME_ML(" + mlRes.topFactors + ")", mlRes.topFactors,
                            st.bestFuzzyScore, 0, "none", st.legacyDrvCount, rec);
                        std::cout << "[SERVER] [ML-GATE-DISABLE-SPOOFER] account=" << acc
                                  << " (NO BAN: unlinked, p=" << std::fixed << std::setprecision(3) << mlRes.rollingEmaProb
                                  << ") factors=" << mlRes.topFactors << " incident=" << incId << "\n";
                        std::cout.flush();
                        SendLine(cli, "ACTION KICK_DISABLE_SPOOFER incidentId=" + incId +
                                      " reason=ML_MIDMATCH_SPOOFER(" + mlRes.topFactors + ")");
                    }
                } else {
                    sessionCounter++;
                    uint64_t nextNonce = (GetTickCount64() * 2862933555777941757ULL) ^ (sessionCounter * 1337ULL);
                    uint64_t nextPhysSeed = (nextNonce * 6364136223846793005ULL) ^ (0x517CC1B727220A95ULL + sessionCounter * 9973ULL);
                    auto nextSpec = kry::BuildNested3LayerVmCapsuleWithSpec(nextNonce, sessionCounter % 11u);
                    st.nonce = nextNonce;
                    st.physSeed = nextPhysSeed;
                    st.activeVmSpec = nextSpec;

                    bool elevatedWatch = (st.quarantinedTier2 || st.adaptiveHoneypot || mlRes.band == "ML_SHADOW_WATCH" || dynSnap.dynamicTier != "TIER-1_TRUSTED");
                    std::ostringstream nHex, pHex;
                    nHex << std::hex << nextNonce;
                    pHex << std::hex << nextPhysSeed;
                    std::string axes = std::to_string(dynSnap.hwScore) + "/" + std::to_string(dynSnap.kernelScore) + "/" +
                                       std::to_string(dynSnap.envScore) + "/" + std::to_string(dynSnap.behaviorScore) + "/" +
                                       std::to_string(dynSnap.networkScore);
                    SendLine(cli, "ACTION CONTINUE nextNonce=" + nHex.str() +
                                  " nextVm=" + kry::VmBytesToHex(nextSpec.capsuleBytes) +
                                  " nextPhysSeed=" + pHex.str() +
                                  " adaptiveHoney=" + std::string(st.adaptiveHoneypot ? "1" : "0") +
                                  " sprtLlr=" + std::to_string(st.sprtLlr).substr(0, 4) +
                                  " watchMode=" + std::string(elevatedWatch ? "1" : "0") +
                                  " trust=" + std::to_string(st.liveTrustScore) +
                                  " tier=" + dynSnap.dynamicTier +
                                  " lowCat=" + dynSnap.lowestCategory +
                                  " axes=" + axes +
                                  " srvMlProb=" + std::to_string(mlRes.rollingEmaProb) +
                                  " srvMlCls=" + mlPredClass +
                                  " srvMlEng=" + mlEngineTag);
                }
            }
        }
        closesocket(cli);
    }

    closesocket(listenSock);
    WSACleanup();
    return 0;
}
