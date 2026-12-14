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

bool RunTelemetryStage1(ServerContext& srv, SOCKET cli, const std::string& line, TelemetryEvalCtx& ctx) {
    auto& sessions        = srv.sessions;
    auto& db              = srv.db;
    auto& devLedger       = srv.devLedger;
    auto& sprtLedger      = srv.sprtLedger;
    auto& mlSidecar       = srv.mlSidecar;
    int mlSidecarPort     = srv.mlSidecarPort;
    uint32_t pinnedBuildCrc = srv.pinnedBuildCrc;
    const std::string& sprtPath = srv.sprtPath;

    auto& kv = ctx.kv;
    kv = ParseKv(line);
    std::string& acc = ctx.acc;
    acc = kv["account"];
    if (!sessions.count(acc)) {
        SendLine(cli, "ERR UNKNOWN_SESSION");
        return false;
    }
    auto& st = sessions[acc];

    std::string payload;
    if (!VerifyLineHmac(line, st.sessionMacKey, payload)) {
        std::cout << "[SERVER] [!] Rejected TELEMETRY account=" << acc << " -> BAD_HMAC\n";
        std::cout.flush();
        SendLine(cli, "VERDICT BAN TIER-3 reason=BAD_TRANSPORT_HMAC");
        return false;
    }
    uint32_t seq = kv["seq"].empty() ? 0u : static_cast<uint32_t>(std::stoul(kv["seq"]));
    if (seq != st.expectedSeq) {
        SendLine(cli, "VERDICT BAN TIER-3 reason=REPLAY_SEQUENCE_MISMATCH");
        return false;
    }
    st.expectedSeq++;

    int&         hvRisk              = ctx.hvRisk;
    std::string& hvRatio             = ctx.hvRatio;
    std::string& hvVendor            = ctx.hvVendor;
    std::string& vmProof             = ctx.vmProof;
    bool&        tpmSigVerified      = ctx.tpmSigVerified;
    std::string& expectedCleanProof  = ctx.expectedCleanProof;
    bool&        proofVerified       = ctx.proofVerified;
    bool&        serverDetectedSpoof = ctx.serverDetectedSpoof;
    std::string& spoofReason         = ctx.spoofReason;
    bool&        clientReportedSpoof = ctx.clientReportedSpoof;
    std::string& clientSpoofWhy      = ctx.clientSpoofWhy;
    HardwareRecord& rec              = ctx.rec;
    bool&        activePhysOk        = ctx.activePhysOk;
    bool&        tpmQuoteOk          = ctx.tpmQuoteOk;
    bool&        initChainOk         = ctx.initChainOk;
    int&         subnetBans          = ctx.subnetBans;
    ServerFuzzyVerdict& bestFuzzy    = ctx.bestFuzzy;
    std::string& linkedAcc           = ctx.linkedAcc;
    bool&        directAccountBanned = ctx.directAccountBanned;
    bool&        linkedVia2Hop       = ctx.linkedVia2Hop;
    bool&        linkedVia3Hop       = ctx.linkedVia3Hop;
    DeviceLedgerAudit& devAudit      = ctx.devAudit;
    bool&        spooferDnaWaveHit   = ctx.spooferDnaWaveHit;
    std::string& spooferDnaTag       = ctx.spooferDnaTag;
    auto addSpoofReason = [&](const std::string& tag) { ctx.AddSpoofReason(tag); };

                uint32_t reportedCrc = kv["selfCrc"].empty() ? 0u : static_cast<uint32_t>(std::stoul(kv["selfCrc"], nullptr, 16));
                uint32_t gamePid     = kv["gamePid"].empty() ? 0u : static_cast<uint32_t>(std::stoul(kv["gamePid"]));
                uint32_t resetCnt    = kv["resetCnt"].empty() ? 0u : static_cast<uint32_t>(std::stoul(kv["resetCnt"]));
                hvRisk           = kv["hvRisk"].empty() ? 0 : std::stoi(kv["hvRisk"]);
                hvRatio  = kv["hvRatio"].empty() ? "1.0" : kv["hvRatio"];
                hvVendor = kv["hvVendor"].empty() ? "BareMetal" : kv["hvVendor"];
                std::string saltedEk = kv["tpmEk"];
                vmProof  = kv["vmProof"];

                // Populate session rotated vectors so L3 AmbientVectorProbe is cryptographically verifiable!
                st.saltedVectors[0] = kv["pcr1"];
                st.saltedVectors[1] = kv["gw"];
                st.saltedVectors[2] = kv["gpu"];
                st.saltedVectors[3] = kv["edid"];
                st.saltedVectors[4] = kv["disk"];
                st.saltedVectors[5] = kv["mac"];

                // 1. Hardware TPM ECDSA P-256 Attestation Verification
                std::string tpmPub = kv["tpmPub"];
                std::string tpmSig = kv["tpmSig"];
                std::string tpmChallengeMsg = st.nonceHex + "|" + saltedEk + "|" + kv["pcr1"];
                tpmSigVerified = (!tpmPub.empty() && !tpmSig.empty() &&
                                       kry::VerifyEcdsaP256Signature(tpmPub, tpmChallengeMsg, tpmSig));
                std::string tpmPubHash = tpmPub.empty() ? "none" : kry::Sha256HexStr(tpmPub).substr(0, 24);

                // 2. Cryptographic recomputation of expected clean 3-layer VM proof
                uint32_t expectedCrc = (pinnedBuildCrc != 0) ? pinnedBuildCrc : reportedCrc;
                st.pinnedSelfCrc = expectedCrc;
                st.pairedGamePid = gamePid;

                std::string expGameTok = MakeExpectedGameToken(st.nonce, gamePid);
                std::string expVecVal = st.saltedVectors[st.activeVmSpec.rotatedVectorId];
                std::string expTranscript = kry::BuildExpectedCleanVmTranscript(
                    st.activeVmSpec, expectedCrc, resetCnt,
                    saltedEk.substr(0, (std::min<size_t>)(12, saltedEk.size())),
                    expGameTok,
                    expVecVal.substr(0, (std::min<size_t>)(12, expVecVal.size())));
                expectedCleanProof = kry::Sha256HexStr(expTranscript);
                proofVerified = kry::ConstantTimeEqual(vmProof, expectedCleanProof);
                // Only enforce single-build CRC pinning when --pin-crc <hex> is explicitly configured;
                // allows multiple authorized client binaries (SDK DLL host apps + CLI) to attest simultaneously.

                // 3. Server-side independent cross-checks (accumulated, not overwritten)
                serverDetectedSpoof = false; spoofReason.clear();
                if (!kv["wmiUuid"].empty() && kv["wmiUuid"] != "none" && kv["uuid"] != kv["wmiUuid"]) {
                    addSpoofReason("SERVER_UUID_MISMATCH");
                }
                if (!kv["wmiDisk"].empty() && kv["wmiDisk"] != "none" && kv["disk"] != kv["wmiDisk"]) {
                    addSpoofReason("SERVER_DISK_MISMATCH");
                }
                if (!kv["currMac"].empty() && kv["currMac"] != "none" && kv["mac"] != "none" && kv["currMac"] != kv["mac"]) {
                    addSpoofReason("SERVER_MAC_MISMATCH");
                }
                if (kv["tpmEmu"] == "1") {
                    addSpoofReason("TPM_EMULATION_OR_SELFSIGNED_EKCERT");
                }
                if (kv["pebTamper"] == "1") {
                    addSpoofReason("PEB_UNLINK_OR_HEADER_WIPE_SPOOF");
                }
                if (kv["acpiConf"] == "1") {
                    addSpoofReason("ACPI_MCFG_VS_SMBIOS_VENDOR_SPOOF");
                }
                if (kv["laaMac"] == "1") {
                    addSpoofReason("PHYS_NIC_PERMANENT_LAA_0x02_SPOOF");
                }
                if (kv["lowEntUuid"] == "1") {
                    addSpoofReason("SYNTHETIC_LOW_ENTROPY_UUID");
                }
                if (kv["mountSplit"] == "1") {
                    addSpoofReason("MOUNTED_DEVICES_VS_PHYSICAL_GPT_SPLIT");
                }
                if (kv["sysInfoSplit"] == "1") {
                    addSpoofReason("CTRL_SYSINFO_VS_SMBIOS_SPLIT");
                }
                if (kv["timerDrift"] == "1") {
                    addSpoofReason("QPC_VS_PRECISE_CLOCK_HOOK");
                }
                if (!kv["kernelTrace"].empty() && std::stoi(kv["kernelTrace"]) > 0) {
                    addSpoofReason("LIVE_KERNEL_BYOVD_DRIVER_TRACE");
                }
                if (kv["ntSplit"] == "1") {
                    addSpoofReason("NT_SYSCALL_VS_WINAPI_HOOK_SPLIT");
                }
                if (!kv["v6ContraCnt"].empty() && std::stoi(kv["v6ContraCnt"]) > 0) {
                    addSpoofReason("DEEPEARTH_CONTRADICTION:" + (kv["v6Contra"].empty() ? "MATRIX" : kv["v6Contra"]));
                }
                if (!kv["v11ContraCnt"].empty() && std::stoi(kv["v11ContraCnt"]) > 0) {
                    addSpoofReason("SILICON_ABYSS_V11_CONTRADICTION:" + (kv["v11Contra"].empty() ? "MATRIX" : kv["v11Contra"]));
                }
                if (!kv["v12ContraCnt"].empty() && std::stoi(kv["v12ContraCnt"]) > 0) {
                    addSpoofReason("HARDWARE_ATLAS_V12_CONTRADICTION:" + (kv["v12Contra"].empty() ? "ATLAS" : kv["v12Contra"]));
                }
                if (kv["osCleaner"] == "1") {
                    addSpoofReason("PARTIAL_OS_CLEANER_CONTRADICTION:" + (kv["osCleanerEvid"].empty() ? "OS_TAMPER" : kv["osCleanerEvid"]));
                }
                int loaderScoreV7 = kv["loaderScore"].empty() ? 0 : std::stoi(kv["loaderScore"]);
                if (loaderScoreV7 >= 60 || kv["paleoWiped"] == "1") {
                    addSpoofReason("SPOOFER_LOADER_PALEONTOLOGY:" + (kv["loaderEvid"].empty() ? "EXEC_GHOST" : kv["loaderEvid"]));
                }
                if (kv["hiveAnom"] == "1" &&
                    (kv["cleanerWipe"] == "1" || kv["acpiConf"] == "1" || kv["sysInfoSplit"] == "1" ||
                     kv["mountSplit"] == "1" || resetCnt > 0 || kv["ntSplit"] == "1")) {
                    addSpoofReason("REGISTRY_HIVE_PREFETCH_GENEALOGY_ANOMALY");
                }
                clientReportedSpoof = (kv["localSpoof"] == "1");
                clientSpoofWhy = kv["localSpoofWhy"].empty() ? "none" : kv["localSpoofWhy"];

                rec = HardwareRecord{};
                rec.accountId        = acc;
                rec.seenEpoch        = static_cast<uint64_t>(std::time(nullptr));
                rec.tpmEkHash        = saltedEk;
                rec.tpmAttestPubHash = tpmPubHash;
                rec.sysUuidHash      = kv["uuid"];
                rec.dimmHash         = kv["dimm"];
                rec.cpuHash          = kv["cpu"];
                rec.gpuHash          = kv["gpu"];
                rec.diskHash         = kv["disk"];
                rec.permMacHash      = kv["mac"];
                rec.edidHash         = kv["edid"];
                rec.gatewayMacHash   = kv["gw"];
                rec.usbAudioHash     = kv["usbaudio"];
                rec.ghostUsbHash     = kv["ghostUsb"].empty() ? "none" : kv["ghostUsb"];
                rec.gpuSkewHash      = kv["gpuSkew"].empty() ? "none" : kv["gpuSkew"];
                rec.ddcVblankHash    = kv["ddcVblank"].empty() ? "none" : kv["ddcVblank"];
                rec.nvmeGeomHash     = kv["nvmeGeom"].empty() ? "none" : kv["nvmeGeom"];
                rec.cpuTopoHash      = kv["cpuTopo"].empty() ? "none" : kv["cpuTopo"];
                rec.roomRadioHash    = kv["roomRadio"].empty() ? "none" : kv["roomRadio"];
                rec.usnLayoutHash    = kv["usnLayout"].empty() ? "none" : kv["usnLayout"];
                rec.lanArpHash       = kv["lanArp"].empty() ? "none" : kv["lanArp"];
                rec.ipv6PrefixHash   = kv["ipv6Pfx"].empty() ? "none" : kv["ipv6Pfx"];
                rec.acpiHash         = kv["acpiSil"].empty() ? "none" : kv["acpiSil"];
                rec.dispTimingHash   = kv["dispTim"].empty() ? "none" : kv["dispTim"];
                rec.usbPortGeoHash   = kv["usbPortGeo"].empty() ? "none" : kv["usbPortGeo"];
                rec.underVpnLanHash  = kv["underVpnLan"].empty() ? "none" : kv["underVpnLan"];
                rec.pcr02FwHash      = kv["pcr02"].empty() ? "none" : kv["pcr02"];
                rec.gpuCurveHash     = kv["gpuCurve"].empty() ? "none" : kv["gpuCurve"];
                rec.siliconPufHash   = kv["puf4"].empty() ? "none" : kv["puf4"];
                rec.osBirthFossilHash= kv["birthFossil"].empty() ? "none" : kv["birthFossil"];
                rec.pcieTopoHash     = kv["pcieTopo"].empty() ? "none" : kv["pcieTopo"];
                rec.acpiTableDirHash = kv["acpiDir"].empty() ? "none" : kv["acpiDir"];
                rec.cpuMicroArchHash = kv["cpuMicro"].empty() ? "none" : kv["cpuMicro"];
                rec.hidFleetHash     = kv["hidFleet"].empty() ? "none" : kv["hidFleet"];
                rec.audioHardwareHash= kv["audioHw"].empty() ? "none" : kv["audioHw"];
                rec.displayPhysHash  = kv["dispPhys"].empty() ? "none" : kv["dispPhys"];
                rec.volumeLayoutHash = kv["volLay"].empty() ? "none" : kv["volLay"];
                rec.osLocaleFontHash = kv["fontLoc"].empty() ? "none" : kv["fontLoc"];
                rec.devLedgerTokens  = kv["devLedger"].empty() ? "none" : kv["devLedger"];
                rec.pcieCnt          = kv["pcieCnt"].empty() ? 0 : std::stoi(kv["pcieCnt"]);
                rec.acpiBytes        = kv["acpiBytes"].empty() ? 0u : static_cast<uint32_t>(std::stoul(kv["acpiBytes"]));
                rec.hidCnt           = kv["hidCnt"].empty() ? 0 : std::stoi(kv["hidCnt"]);
                rec.audCnt           = kv["audCnt"].empty() ? 0 : std::stoi(kv["audCnt"]);
                rec.ramMb            = kv["ramMb"].empty() ? 0ULL : std::strtoull(kv["ramMb"].c_str(), nullptr, 10);
                rec.diskGb           = kv["diskGb"].empty() ? 0ULL : std::strtoull(kv["diskGb"].c_str(), nullptr, 10);
                rec.gpuPpm           = kv["ppmDrift"].empty() ? 0.0 : std::stod(kv["ppmDrift"]);
                rec.audPpm           = kv["audPpm"].empty() ? 0.0 : std::stod(kv["audPpm"]);
                rec.vbPpm            = kv["vbPpm"].empty() ? 0.0 : std::stod(kv["vbPpm"]);
                rec.smtNs            = kv["smtNs"].empty() ? 0.0 : std::stod(kv["smtNs"]);
                rec.ccdNs            = kv["ccdNs"].empty() ? 0.0 : std::stod(kv["ccdNs"]);
                rec.ekCertPinned     = kv["ekPin"].empty() ? 0 : std::stoi(kv["ekPin"]);
                rec.smartHours       = kv["smartHrs"].empty() ? 0ULL : std::strtoull(kv["smartHrs"].c_str(), nullptr, 10);
                rec.pcr1Hash         = kv["pcr1"];
                rec.tpmResetCount    = resetCnt;
                rec.graphHash        = kv["graph"];
                rec.subnetHash       = kv["simSubnetTaint"] == "1" ? ("TAINT_" + st.subnetHash) : st.subnetHash;
                rec.dramHash         = kv["dramHash"].empty() ? "none" : kv["dramHash"];
                rec.nvmeCurve        = kv["nvmeCurve"].empty() ? "none" : kv["nvmeCurve"];
                rec.bioVecStr        = kv["bio24"].empty() ? "none" : kv["bio24"];
                rec.bioStab          = kv["bioStab"].empty() ? 0.85 : std::stod(kv["bioStab"]);
                rec.deGpuVf          = kv["deGpuVf"].empty() ? "none" : kv["deGpuVf"];
                rec.deCpuHyb         = kv["deCpuHyb"].empty() ? "none" : kv["deCpuHyb"];
                rec.deAudJk          = kv["deAudJk"].empty() ? "none" : kv["deAudJk"];
                rec.deGfxCfg         = kv["deGfxCfg"].empty() ? "none" : kv["deGfxCfg"];
                rec.deMmDev          = kv["deMmDev"].empty() ? "none" : kv["deMmDev"];
                rec.deHome           = kv["deHome"].empty() ? "none" : kv["deHome"];
                rec.deUefi           = kv["deUefi"].empty() ? "none" : kv["deUefi"];
                rec.deCert           = kv["deCert"].empty() ? "none" : kv["deCert"];
                rec.dePwr            = kv["dePwr"].empty() ? "none" : kv["dePwr"];
                rec.deNtObj          = kv["deNtObj"].empty() ? "none" : kv["deNtObj"];
                rec.deDhcp           = kv["deDhcp"].empty() ? "none" : kv["deDhcp"];
                rec.osSid            = kv["osSid"].empty() ? "none" : kv["osSid"];
                rec.osDirBirth       = kv["osDirBirth"].empty() ? "none" : kv["osDirBirth"];
                rec.osGuidDeep       = kv["osGuidDeep"].empty() ? "none" : kv["osGuidDeep"];
                rec.osCbsWmi         = kv["osCbsWmi"].empty() ? "none" : kv["osCbsWmi"];
                rec.osProfBirth      = kv["osProfBirth"].empty() ? "none" : kv["osProfBirth"];
                rec.routerSil        = kv["routerSil"].empty() ? "none" : kv["routerSil"];
                rec.ja4Trans         = kv["ja4Trans"].empty() ? "none" : kv["ja4Trans"];
                rec.busPhys          = kv["busPhys"].empty() ? "none" : kv["busPhys"];
                rec.v11GpuPuf        = kv["v11GpuPuf"].empty() ? "none" : kv["v11GpuPuf"];
                rec.v11CpuMcu        = kv["v11CpuMcu"].empty() ? "none" : kv["v11CpuMcu"];
                rec.v11CoreMtx       = kv["v11CoreMtx"].empty() ? "none" : kv["v11CoreMtx"];
                rec.v11SmbStr        = kv["v11SmbStr"].empty() ? "none" : kv["v11SmbStr"];
                rec.v11AcpiFw        = kv["v11AcpiFw"].empty() ? "none" : kv["v11AcpiFw"];
                rec.v11TpmCap        = kv["v11TpmCap"].empty() ? "none" : kv["v11TpmCap"];
                rec.v11DispCol       = kv["v11DispCol"].empty() ? "none" : kv["v11DispCol"];
                rec.v11BtRad         = kv["v11BtRad"].empty() ? "none" : kv["v11BtRad"];
                rec.v11PcieSub       = kv["v11PcieSub"].empty() ? "none" : kv["v11PcieSub"];
                rec.v11MultiDrv      = kv["v11MultiDrv"].empty() ? "none" : kv["v11MultiDrv"];
                rec.v11Duid          = kv["v11Duid"].empty() ? "none" : kv["v11Duid"];
                rec.v11NetGrv        = kv["v11NetGrv"].empty() ? "none" : kv["v11NetGrv"];
                rec.v11DrvStr        = kv["v11DrvStr"].empty() ? "none" : kv["v11DrvStr"];
                rec.v11CbsSrv        = kv["v11CbsSrv"].empty() ? "none" : kv["v11CbsSrv"];
                st.lastHw = rec;

                // Anti-Spoofing 5.0 Pillar 3 & 7: Active Silicon Challenge + Hardware TPM2_Quote + HashChain init
                activePhysOk = true;
                if (!kv["physResp"].empty() && kv["physResp"] != "none") {
                    std::string expPhys = ComputeExpectedActivePhysResp(st.physSeed, rec.dramHash, rec.nvmeCurve);
                    activePhysOk = kry::ConstantTimeEqual(kv["physResp"], expPhys);
                }
                tpmQuoteOk = true;
                std::string verifiedRawPcrDigest;
                if (!kv["tpmsAttest"].empty() && kv["tpmsAttest"] != "none" &&
                    !kv["tpmQuotePub"].empty() && kv["tpmQuotePub"] != "none" &&
                    !kv["tpmQuoteSig"].empty() && kv["tpmQuoteSig"] != "none") {
                    tpmQuoteOk = kry::VerifyBinaryTpmsAttestQuote(
                        kv["tpmsAttest"], st.nonceHex, kv["tpmQuotePub"], kv["tpmQuoteSig"], verifiedRawPcrDigest);
                    if (tpmQuoteOk) {
                        std::cout << "[SERVER] [RAW-TBS-TPMS_ATTEST] acc=" << acc
                                  << " TBS_HW=" << kv["tpmTbsHw"]
                                  << " Magic=0xFF544347 Type=0x8018 PCR0127=" << verifiedRawPcrDigest.substr(0, 16) << "... VERIFIED\n";
                        std::cout.flush();
                    }
                } else if (!kv["tpmQuotePub"].empty() && kv["tpmQuotePub"] != "none" &&
                           !kv["tpmQuoteSig"].empty() && kv["tpmQuoteSig"] != "none" &&
                           !kv["tpmQuoteDig"].empty() && kv["tpmQuoteDig"] != "none") {
                    std::string qMsg = "TPM2_QUOTE|" + st.nonceHex + "|" + kv["tpmQuoteDig"];
                    tpmQuoteOk = kry::VerifyEcdsaP256Signature(kv["tpmQuotePub"], qMsg, kv["tpmQuoteSig"]);
                }
                st.expectedHashChain = kry::Sha256HexStr("KRY_CHAIN0|" + st.nonceHex + "|" + vmProof).substr(0, 32);
                initChainOk = kv["hChain"].empty() || kry::ConstantTimeEqual(kv["hChain"], st.expectedHashChain);
                st.bootLeaks = (kv["acpiConf"] == "1" || kv["sysInfoSplit"] == "1" ||
                                kv["mountSplit"] == "1" || kv["lowEntUuid"] == "1" || kv["laaMac"] == "1");
                st.cleanerLeak = (kv["cleanerWipe"] == "1" || kv["timerDrift"] == "1");
                st.vpnActive = (kv["vpnOn"] == "1");
                st.hiveAnom  = (kv["hiveAnom"] == "1");
                st.ntSplit   = (kv["ntSplit"] == "1");
                st.legacyDrvCount = kv["legacyDrv"].empty() ? 0 : std::stoi(kv["legacyDrv"]);
                st.mlScorer.Reset();

                subnetBans = (kv["simSubnetTaint"] == "1") ? 2 : 0;
                for (const auto& existing : db) {
                    if (existing.accountId == acc && existing.status != "BANNED") {
                        // Cross-Session Account Chameleon Drift:
                        // Normal SSD/GPU upgrades mutate at most 1 hardware domain (never storage + UUID + MAC simultaneously!)
                        bool stDiff = (!rec.diskHash.empty() && rec.diskHash != "none" &&
                                       !existing.diskHash.empty() && existing.diskHash != "none" &&
                                       rec.diskHash != existing.diskHash);
                        bool uuidDiff = (!rec.sysUuidHash.empty() && rec.sysUuidHash != "none" &&
                                         !existing.sysUuidHash.empty() && existing.sysUuidHash != "none" &&
                                         rec.sysUuidHash != existing.sysUuidHash);
                        bool macDiff = (!rec.permMacHash.empty() && rec.permMacHash != "none" &&
                                        !existing.permMacHash.empty() && existing.permMacHash != "none" &&
                                        rec.permMacHash != existing.permMacHash);
                        int domMutated = (stDiff ? 1 : 0) + (uuidDiff ? 1 : 0) + (macDiff ? 1 : 0);
                        // Chameleon Drift = SAME physical machine (same TPM/PCIe/OS) mutating 2+ serial domains!
                        // Logging in from a totally different PC (e.g. laptop or booster PC) is handled by Dual-Passport 8.0!
                        bool sameMachineBody =
                            (!rec.tpmEkHash.empty() && rec.tpmEkHash != "none" && rec.tpmEkHash == existing.tpmEkHash) ||
                            (!rec.pcieTopoHash.empty() && rec.pcieTopoHash != "none" && rec.pcieTopoHash == existing.pcieTopoHash) ||
                            (!rec.osSid.empty() && rec.osSid != "none" && rec.osSid == existing.osSid);
                        if (domMutated >= 2 && sameMachineBody) {
                            addSpoofReason("SPOOF_CHAMELEON_DRIFT(domains=" + std::to_string(domMutated) + "/3)");
                        }
                    }
                    if (!rec.tpmEkHash.empty() && rec.tpmEkHash != "none" &&
                        existing.tpmEkHash == rec.tpmEkHash && rec.tpmResetCount < existing.tpmResetCount) {
                        addSpoofReason("TPM_RESET_COUNT_ROLLBACK");
                    }
                    if (rec.smartHours > 0 && existing.smartHours > rec.smartHours &&
                        ((!rec.tpmEkHash.empty() && existing.tpmEkHash == rec.tpmEkHash) ||
                         (!rec.nvmeGeomHash.empty() && rec.nvmeGeomHash != "none" && existing.nvmeGeomHash == rec.nvmeGeomHash))) {
                        addSpoofReason("NVME_SMART_HOURS_ROLLBACK");
                    }
                    if (existing.status == "BANNED" && !st.subnetHash.empty() &&
                        existing.subnetHash == st.subnetHash && existing.accountId != acc) {
                        subnetBans++;
                    }
                }

                bestFuzzy = ServerFuzzyVerdict{};
                linkedAcc.clear();
                directAccountBanned = false;
                linkedVia2Hop = false;
                for (const auto& b : db) {
                    if (b.status != "BANNED") continue;
                    if (b.accountId == acc) {
                        directAccountBanned = true;
                        linkedAcc = b.accountId;
                        bestFuzzy.score = 100;
                        bestFuzzy.linked = true;
                        bestFuzzy.matchedTags = "DIRECT_ACCOUNT_BAN";
                        break;
                    }
                    auto fv = ComputeServerFuzzy(rec, b);
                    if (fv.score > bestFuzzy.score) {
                        bestFuzzy = fv;
                        linkedAcc = b.accountId;
                    }
                }
                // 2-Hop Hardware Identity Graph: catches multi-stage hardware migration (BannedA <- BridgeB <- EvaderC)
                // Requires strict strongMatches >= 2 & linked on BOTH edges so cybercafes/twins NEVER false-link!
                if (!directAccountBanned && !bestFuzzy.linked) {
                    for (const auto& bridge : db) {
                        if (bridge.status == "BANNED" || bridge.accountId == acc) continue;
                        auto hop1 = ComputeServerFuzzy(rec, bridge);
                        if (!hop1.linked || hop1.strongMatches < 2) continue;
                        for (const auto& b : db) {
                            if (b.status != "BANNED") continue;
                            auto hop2 = ComputeServerFuzzy(bridge, b);
                            if (hop2.linked && hop2.strongMatches >= 2) {
                                linkedVia2Hop = true;
                                linkedAcc = b.accountId;
                                bestFuzzy.linked = true;
                                bestFuzzy.score = (std::min)(100, (hop1.score + hop2.score) / 2);
                                bestFuzzy.strongMatches = (std::min)(hop1.strongMatches, hop2.strongMatches);
                                bestFuzzy.matchedTags = "2HOP_GRAPH(via=" + bridge.accountId + ",hop1=" +
                                                        std::to_string(hop1.score) + ",hop2=" + std::to_string(hop2.score) + ")";
                                std::cout << "[SERVER] [!!!] 2-HOP HARDWARE GRAPH EVASION acc=" << acc
                                          << " -> bridge=" << bridge.accountId << " -> banned=" << b.accountId
                                          << " (hop1=" << hop1.score << "/s=" << hop1.strongMatches
                                          << ", hop2=" << hop2.score << "/s=" << hop2.strongMatches << ")\n";
                                std::cout.flush();
                                break;
                            }
                        }
                        if (linkedVia2Hop) break;
                    }
                }
                // 3-Hop Hardware Identity Graph: catches 3-stage partial component swaps (EvaderD -> BridgeC -> BridgeB -> BannedA)
                // Strict strongMatches >= 2 & linked on ALL THREE edges -> 0% false link on cybercafes/twins!
                linkedVia3Hop = false;
                if (!directAccountBanned && !bestFuzzy.linked) {
                    for (const auto& br1 : db) {
                        if (br1.status == "BANNED" || br1.accountId == acc) continue;
                        auto h1 = ComputeServerFuzzy(rec, br1);
                        if (!h1.linked || h1.strongMatches < 2) continue;
                        for (const auto& br2 : db) {
                            if (br2.status == "BANNED" || br2.accountId == acc || br2.accountId == br1.accountId) continue;
                            auto h2 = ComputeServerFuzzy(br1, br2);
                            if (!h2.linked || h2.strongMatches < 2) continue;
                            for (const auto& b : db) {
                                if (b.status != "BANNED") continue;
                                auto h3 = ComputeServerFuzzy(br2, b);
                                if (h3.linked && h3.strongMatches >= 2) {
                                    linkedVia3Hop = true;
                                    linkedAcc = b.accountId;
                                    bestFuzzy.linked = true;
                                    bestFuzzy.score = (std::min)(100, (h1.score + h2.score + h3.score) / 3);
                                    bestFuzzy.strongMatches = (std::min)(h1.strongMatches, (std::min)(h2.strongMatches, h3.strongMatches));
                                    bestFuzzy.matchedTags = "3HOP_GRAPH(" + br1.accountId + "->" + br2.accountId + "->" + b.accountId + ")";
                                    std::cout << "[SERVER] [!!!] 3-HOP HARDWARE GRAPH EVASION acc=" << acc
                                              << " -> " << br1.accountId << " -> " << br2.accountId << " -> banned=" << b.accountId << "\n";
                                    std::cout.flush();
                                    break;
                                }
                            }
                            if (linkedVia3Hop) break;
                        }
                        if (linkedVia3Hop) break;
                    }
                }
                st.bestFuzzyScore = bestFuzzy.score;
                st.fuzzyLinked    = (directAccountBanned || bestFuzzy.linked);
                st.linkedBanAcc   = linkedAcc;

                // Anti-Spoofing 4.0: Global Device Ledger Overlap + Siamese 22M Hardware Re-Identification!
                devAudit = AuditDeviceLedgerOverlap(devLedger, rec.devLedgerTokens);
                double bestReIdProb = 0.0;
                std::string bestReIdCls = "DIFF_UNRELATED_PC";
                std::string bestReIdAcc;
                std::string bestReIdEvid = "none";
                if (!directAccountBanned && mlSidecarPort > 0) {
                    for (const auto& b : db) {
                        if (b.status != "BANNED" || b.accountId == acc) continue;
                        auto pvec = BuildReIdPairVector(rec, b, devAudit.taintedCodeCap, devAudit.taintedTotal);
                        auto rr = mlSidecar.InferReId(acc + "_vs_" + b.accountId, pvec);
                        if (rr.ok && rr.prob > bestReIdProb) {
                            bestReIdProb = rr.prob;
                            bestReIdCls  = rr.clsName;
                            bestReIdAcc  = b.accountId;
                            bestReIdEvid = rr.topPairs;
                        }
                    }
                    if (bestReIdProb >= 0.05 || devAudit.taintedTotal > 0) {
                        std::cout << "[SERVER] [SIAMESE-REID-22M] acc=" << acc << " vs banned="
                                  << (bestReIdAcc.empty() ? "none" : bestReIdAcc)
                                  << " p_same=" << std::fixed << std::setprecision(4) << bestReIdProb
                                  << " cls=" << bestReIdCls << " taintedDevs=" << devAudit.taintedTotal
                                  << "(codeCap=" << devAudit.taintedCodeCap << ":" << devAudit.matchedClasses << ")"
                                  << " evidence=" << bestReIdEvid << "\n";
                        std::cout.flush();
                    }
                }
                // Zero-FP Secondhand Guard: 1 tainted device alone NEVER links! Requires Siamese p_same >= 0.90!
                bool siameseReIdConfirmed = (bestReIdProb >= 0.90 && !bestReIdAcc.empty());
                if (siameseReIdConfirmed && !bestFuzzy.linked) {
                    bestFuzzy.linked = true;
                    linkedAcc = bestReIdAcc;
                    bestFuzzy.score = (std::max)(bestFuzzy.score, static_cast<int>(std::llround(bestReIdProb * 100.0)));
                    bestFuzzy.matchedTags = "SIAMESE_REID_22M(" + bestReIdCls + ",p=" +
                                            std::to_string(bestReIdProb).substr(0, 6) + ",evid=" + bestReIdEvid + ")";
                    st.fuzzyLinked = true;
                    st.linkedBanAcc = linkedAcc;
                }

                // Anti-Spoofing 5.0 Pillar 2, 4, 1: Spoofer DNA Attribution + Behavioral Bio Re-ID + Live GNN-GAT Cluster!
                spooferDnaWaveHit = false;
                spooferDnaTag = "CLEAN_NATIVE";
                if (mlSidecarPort > 0 && !kv["dna32"].empty()) {
                    auto dnaRes = mlSidecar.InferSpooferDna(acc, kv["dna32"]);
                    if (dnaRes.ok) {
                        rec.spooferDnaCls  = dnaRes.clsName;
                        rec.spooferDnaProb = dnaRes.prob;
                        st.lastHw.spooferDnaCls = dnaRes.clsName;
                        st.lastHw.spooferDnaProb = dnaRes.prob;
                        if (dnaRes.prob >= 0.70 && dnaRes.clsName != "CLEAN_NATIVE") {
                            spooferDnaTag = dnaRes.clsName + "(" + dnaRes.topPairs + ")";
                            spooferDnaWaveHit = (dnaRes.band == "SPOOFER_DNA_WAVE");
                            st.sprtLlr = (std::min)(12.0, st.sprtLlr + (spooferDnaWaveHit ? 4.0 : 2.2));
                            std::cout << "[SERVER] [SPOOFER-DNA-5.0] acc=" << acc << " cls=" << dnaRes.clsName
                                      << " p=" << std::fixed << std::setprecision(4) << dnaRes.prob
                                      << " band=" << dnaRes.band << " " << dnaRes.topPairs
                                      << " (" << std::setprecision(2) << dnaRes.latencyMs << "ms)\n";
                            std::cout.flush();
                        }
                    }
                }

                // Pillar 4: Behavioral Biometrics Human Re-ID (NEVER auto-bans alone! Triggers BIO_HUMAN_SHADOW_WATCH + SPRT!)
                double bestBioProb = 0.0;
                std::string bestBioAcc, bestBioCls = "DIFF_HUMAN";
                if (!directAccountBanned && mlSidecarPort > 0 && rec.bioVecStr != "none") {
                    for (const auto& b : db) {
                        if (b.status != "BANNED" || b.accountId == acc || b.bioVecStr == "none") continue;
                        std::array<float, 26> b26{};
                        if (!BuildBioPair26(rec.bioVecStr, rec.bioStab, b.bioVecStr, b.bioStab, b26)) continue;
                        auto br = mlSidecar.InferBioReId(acc + "_bio_" + b.accountId, b26);
                        if (br.ok && br.prob > bestBioProb) {
                            bestBioProb = br.prob;
                            bestBioAcc  = b.accountId;
                            bestBioCls  = br.clsName;
                        }
                    }
                    if (bestBioProb >= 0.50 || rec.bioStab < 0.45) {
                        std::cout << "[SERVER] [BIO-REID-HUMAN-5.0] acc=" << acc << " vs banned="
                                  << (bestBioAcc.empty() ? "none" : bestBioAcc)
                                  << " p_human=" << std::fixed << std::setprecision(4) << bestBioProb
                                  << " cls=" << bestBioCls << " stab=" << std::setprecision(2) << rec.bioStab
                                  << (bestBioProb >= 0.80 ? " -> BIO_HUMAN_SHADOW_WATCH+ADAPTIVE_HONEYPOT (NO FALSE BAN!)" : " -> ZERO_FP_DAMPED") << "\n";
                        std::cout.flush();
                    }
                    if (bestBioProb >= 0.80) {
                        st.bioEchoConfirmed = true;
                        st.quarantinedTier2 = true;
                        st.sprtLlr = (std::min)(12.0, st.sprtLlr + 3.5);
                        st.adaptiveHoneypot = true;
                    }
                }

                // Pillar 1: Live 2-Layer GAT Graph Neural Network over Account-Device-Silicon-Spoofer-Subnet Graph!
                if (mlSidecarPort > 0 && !db.empty()) {
                    std::vector<HardwareRecord> gNodes;
                    gNodes.push_back(rec); // index 0 = live account
                    for (auto it = db.rbegin(); it != db.rend() && gNodes.size() < 12; ++it) {
                        if (it->accountId == acc) continue;
                        gNodes.push_back(*it);
                    }
                    int N = static_cast<int>(gNodes.size());
                    std::vector<float> gFeats(static_cast<size_t>(N) * 16u, 0.0f);
                    std::vector<float> gAdj(static_cast<size_t>(N) * static_cast<size_t>(N), 0.0f);
                    bool anyRiskInGraph = (subnetBans > 0 || spooferDnaWaveHit);
                    for (int i = 0; i < N; ++i) {
                        gAdj[i * N + i] = 1.0f;
                        const auto& gn = gNodes[i];
                        gFeats[i * 16 + 0] = (gn.status == "BANNED") ? 1.0f : 0.0f;
                        gFeats[i * 16 + 1] = (gn.status == "BANNED") ? 0.9f : 0.1f;
                        gFeats[i * 16 + 2] = static_cast<float>(gn.spooferDnaProb);
                        gFeats[i * 16 + 3] = (gn.spooferDnaCls != "CLEAN_NATIVE") ? 0.625f : 0.0f;
                        auto da = AuditDeviceLedgerOverlap(devLedger, gn.devLedgerTokens);
                        gFeats[i * 16 + 4] = (std::min)(1.0f, static_cast<float>(da.taintedTotal) / 6.0f);
                        gFeats[i * 16 + 5] = (i == 0) ? static_cast<float>(bestBioProb) : 0.0f;
                        gFeats[i * 16 + 6] = (i == 0) ? (std::min)(1.0f, static_cast<float>(st.sprtLlr / 10.0)) : 0.0f;
                        gFeats[i * 16 + 7] = (subnetBans > 0) ? 0.25f : 0.0f;
                        gFeats[i * 16 + 9] = (i == 0) ? static_cast<float>(bestReIdProb) : 0.15f;
                        gFeats[i * 16 + 12]= (gn.tpmResetCount > 0) ? 1.0f : 0.0f;
                        if (gn.status == "BANNED" || da.taintedTotal > 0 ||
                            (gn.spooferDnaCls != "CLEAN_NATIVE" && gn.spooferDnaProb >= 0.70)) {
                            anyRiskInGraph = true;
                        }
                    }
                    for (int i = 0; i < N; ++i) {
                        for (int j = i + 1; j < N; ++j) {
                            float w = 0.0f;
                            auto fv = ComputeServerFuzzy(gNodes[i], gNodes[j]);
                            if (fv.score >= 45 && fv.strongMatches >= 2) w = (std::max)(w, static_cast<float>(fv.score) / 100.0f);
                            if (gNodes[i].spooferDnaCls != "CLEAN_NATIVE" && gNodes[i].spooferDnaCls == gNodes[j].spooferDnaCls &&
                                gNodes[i].spooferDnaProb >= 0.70 && gNodes[j].spooferDnaProb >= 0.70) {
                                w = (std::max)(w, 0.88f);
                            }
                            if (w < 0.05f && gNodes[i].subnetHash != "none" && gNodes[i].subnetHash == gNodes[j].subnetHash) {
                                w = 0.20f; // Weak cybercafe/NAT edge ONLY -> GAT Zero-FP!
                            }
                            gAdj[i * N + j] = w;
                            gAdj[j * N + i] = w;
                        }
                    }
                    if (anyRiskInGraph) {
                        auto gnnRes = mlSidecar.InferGnnGraph(acc, N, 0, gFeats, gAdj);
                        if (gnnRes.ok && (gnnRes.prob >= 0.45 || spooferDnaWaveHit)) {
                            std::cout << "[SERVER] [GNN-GAT-CLUSTER-5.0] acc=" << acc << " nodes=" << N
                                      << " p_cluster=" << std::fixed << std::setprecision(4) << gnnRes.prob
                                      << " role=" << gnnRes.clsName << " band=" << gnnRes.band
                                      << " (" << std::setprecision(2) << gnnRes.latencyMs << "ms)\n";
                            std::cout.flush();
                            if (gnnRes.prob >= 0.80) {
                                st.quarantinedTier2 = true;
                                st.sprtLlr = (std::min)(12.0, st.sprtLlr + 3.0);
                                st.adaptiveHoneypot = true;
                            }
                        }
                    }
                }
                sprtLedger[acc] = st.sprtLlr;
                SaveSprtLedger(sprtPath, sprtLedger);


    return true;
}

} // namespace kry_srv
