#include "server_storage.hpp"
#include <algorithm>
#include <cmath>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>

namespace kry_srv {

std::string MakeExpectedGameToken(uint64_t nonce, uint32_t gamePid) {
    if (gamePid == 0) return "no_game_client";
    uint64_t h = (nonce ^ 0xA55AA55A1337C0DEULL) * 6364136223846793005ULL;
    h ^= (static_cast<uint64_t>(gamePid) << 32) ^ 0x4B525907ULL;
    std::ostringstream oss;
    oss << std::hex << std::setfill('0') << std::setw(16) << h;
    return oss.str();
}

std::map<std::string, std::string> ParseKv(const std::string& line) {
    std::map<std::string, std::string> kv;
    std::istringstream iss(line);
    std::string tok;
    while (iss >> tok) {
        auto eq = tok.find('=');
        if (eq != std::string::npos) kv[tok.substr(0, eq)] = tok.substr(eq + 1);
    }
    return kv;
}

bool VerifyLineHmac(const std::string& line, const std::string& sessionMacKey, std::string& outPayload) {
    auto pos = line.rfind(" sig=");
    if (pos == std::string::npos) return false;
    outPayload = line.substr(0, pos);
    std::string sig = line.substr(pos + 5);
    std::string expected = kry::HmacSha256HexStr(sessionMacKey, outPayload);
    return kry::ConstantTimeEqual(sig, expected);
}

std::string MakeSignedBanTracer(const std::string& acc, const std::string& salt) {
    std::string safeAcc = acc.empty() ? "unknown" : acc;
    for (char& c : safeAcc) {
        if (c == '_' || c == ' ') c = '-';
    }
    std::string ep = std::to_string(static_cast<uint64_t>(std::time(nullptr)));
    std::string mac = kry::HmacSha256HexStr(salt, "TRACER|" + safeAcc + "|" + ep).substr(0, 16);
    return "KRYT1_" + safeAcc + "_" + ep + "_" + mac;
}

bool VerifySignedBanTracer(const std::string& tok, const std::string& salt, std::string& outOriginAcc) {
    if (tok.empty() || tok == "none" || tok.rfind("KRYT1_", 0) != 0) return false;
    auto p1 = tok.find('_', 6);
    if (p1 == std::string::npos) return false;
    auto p2 = tok.find('_', p1 + 1);
    if (p2 == std::string::npos) return false;
    std::string acc = tok.substr(6, p1 - 6);
    std::string ep  = tok.substr(p1 + 1, p2 - p1 - 1);
    std::string mac = tok.substr(p2 + 1);
    if (acc.empty() || ep.empty() || mac.size() != 16) return false;
    std::string expMac = kry::HmacSha256HexStr(salt, "TRACER|" + acc + "|" + ep).substr(0, 16);
    if (!kry::ConstantTimeEqual(mac, expMac)) return false;
    outOriginAcc = acc;
    return true;
}

std::vector<HardwareRecord> LoadDb(const std::string& dbPath, uint64_t nowEpoch, uint64_t ttlSec, uint64_t cooldownSec, int& outPruned, int& outCooledDown) {
    outPruned = 0;
    outCooledDown = 0;
    std::vector<HardwareRecord> out;
    std::ifstream f(dbPath);
    std::string line;
    while (std::getline(f, line)) {
        if (line.empty() || line[0] == '#') continue;
        auto kv = ParseKv(line);
        if (kv["account"].empty()) continue;
        HardwareRecord r;
        r.accountId        = kv["account"];
        r.status           = kv["status"].empty() ? "CLEAN" : kv["status"];
        r.banReason        = kv["reason"];
        r.seenEpoch        = kv["seen"].empty() ? nowEpoch : std::strtoull(kv["seen"].c_str(), nullptr, 10);
        r.tpmEkHash        = kv["tpmEk"];
        r.tpmAttestPubHash = kv["tpmPubH"];
        r.sysUuidHash      = kv["uuid"];
        r.dimmHash         = kv["dimm"];
        r.cpuHash          = kv["cpu"];
        r.gpuHash          = kv["gpu"];
        r.diskHash         = kv["disk"];
        r.permMacHash      = kv["mac"];
        r.edidHash         = kv["edid"];
        r.gatewayMacHash   = kv["gw"];
        r.usbAudioHash     = kv["usbaudio"];
        r.ghostUsbHash     = kv["ghostUsb"].empty() ? "none" : kv["ghostUsb"];
        r.gpuSkewHash      = kv["gpuSkew"].empty() ? "none" : kv["gpuSkew"];
        r.ddcVblankHash    = kv["ddcVblank"].empty() ? "none" : kv["ddcVblank"];
        r.nvmeGeomHash     = kv["nvmeGeom"].empty() ? "none" : kv["nvmeGeom"];
        r.cpuTopoHash      = kv["cpuTopo"].empty() ? "none" : kv["cpuTopo"];
        r.roomRadioHash    = kv["roomRadio"].empty() ? "none" : kv["roomRadio"];
        r.usnLayoutHash    = kv["usnLayout"].empty() ? "none" : kv["usnLayout"];
        r.lanArpHash       = kv["lanArp"].empty() ? "none" : kv["lanArp"];
        r.ipv6PrefixHash   = kv["ipv6Pfx"].empty() ? "none" : kv["ipv6Pfx"];
        r.acpiHash         = kv["acpiSil"].empty() ? "none" : kv["acpiSil"];
        r.dispTimingHash   = kv["dispTim"].empty() ? "none" : kv["dispTim"];
        r.usbPortGeoHash   = kv["usbPortGeo"].empty() ? "none" : kv["usbPortGeo"];
        r.underVpnLanHash  = kv["underVpnLan"].empty() ? "none" : kv["underVpnLan"];
        r.pcr02FwHash      = kv["pcr02"].empty() ? "none" : kv["pcr02"];
        r.gpuCurveHash     = kv["gpuCurve"].empty() ? "none" : kv["gpuCurve"];
        r.siliconPufHash   = kv["puf4"].empty() ? "none" : kv["puf4"];
        r.osBirthFossilHash= kv["birthFossil"].empty() ? "none" : kv["birthFossil"];
        r.pcieTopoHash     = kv["pcieTopo"].empty() ? "none" : kv["pcieTopo"];
        r.acpiTableDirHash = kv["acpiDir"].empty() ? "none" : kv["acpiDir"];
        r.cpuMicroArchHash = kv["cpuMicro"].empty() ? "none" : kv["cpuMicro"];
        r.hidFleetHash     = kv["hidFleet"].empty() ? "none" : kv["hidFleet"];
        r.audioHardwareHash= kv["audioHw"].empty() ? "none" : kv["audioHw"];
        r.displayPhysHash  = kv["dispPhys"].empty() ? "none" : kv["dispPhys"];
        r.volumeLayoutHash = kv["volLay"].empty() ? "none" : kv["volLay"];
        r.osLocaleFontHash = kv["fontLoc"].empty() ? "none" : kv["fontLoc"];
        r.devLedgerTokens  = kv["devLedger"].empty() ? "none" : kv["devLedger"];
        r.pcieCnt          = kv["pcieCnt"].empty() ? 0 : std::stoi(kv["pcieCnt"]);
        r.acpiBytes        = kv["acpiBytes"].empty() ? 0u : static_cast<uint32_t>(std::stoul(kv["acpiBytes"]));
        r.hidCnt           = kv["hidCnt"].empty() ? 0 : std::stoi(kv["hidCnt"]);
        r.audCnt           = kv["audCnt"].empty() ? 0 : std::stoi(kv["audCnt"]);
        r.ramMb            = kv["ramMb"].empty() ? 0ULL : std::strtoull(kv["ramMb"].c_str(), nullptr, 10);
        r.diskGb           = kv["diskGb"].empty() ? 0ULL : std::strtoull(kv["diskGb"].c_str(), nullptr, 10);
        r.gpuPpm           = kv["gpuPpm"].empty() ? 0.0 : std::stod(kv["gpuPpm"]);
        r.audPpm           = kv["audPpm"].empty() ? 0.0 : std::stod(kv["audPpm"]);
        r.vbPpm            = kv["vbPpm"].empty() ? 0.0 : std::stod(kv["vbPpm"]);
        r.smtNs            = kv["smtNs"].empty() ? 0.0 : std::stod(kv["smtNs"]);
        r.ccdNs            = kv["ccdNs"].empty() ? 0.0 : std::stod(kv["ccdNs"]);
        r.ekCertPinned     = kv["ekPin"].empty() ? 0 : std::stoi(kv["ekPin"]);
        r.smartHours       = kv["smartHrs"].empty() ? 0ULL : std::strtoull(kv["smartHrs"].c_str(), nullptr, 10);
        r.pcr1Hash         = kv["pcr1"];
        r.tpmResetCount    = kv["resetCnt"].empty() ? 0u : static_cast<uint32_t>(std::stoul(kv["resetCnt"]));
        r.graphHash        = kv["graph"];
        r.subnetHash       = kv["subnet"].empty() ? "none" : kv["subnet"];
        r.dramHash         = kv["dramHash"].empty() ? "none" : kv["dramHash"];
        r.nvmeCurve        = kv["nvmeCurve"].empty() ? "none" : kv["nvmeCurve"];
        r.bioVecStr        = kv["bio24"].empty() ? "none" : kv["bio24"];
        r.bioStab          = kv["bioStab"].empty() ? 0.85 : std::stod(kv["bioStab"]);
        r.spooferDnaCls    = kv["dnaCls"].empty() ? "CLEAN_NATIVE" : kv["dnaCls"];
        r.spooferDnaProb   = kv["dnaProb"].empty() ? 0.0 : std::stod(kv["dnaProb"]);
        r.deGpuVf          = kv["deGpuVf"].empty() ? "none" : kv["deGpuVf"];
        r.deCpuHyb         = kv["deCpuHyb"].empty() ? "none" : kv["deCpuHyb"];
        r.deAudJk          = kv["deAudJk"].empty() ? "none" : kv["deAudJk"];
        r.deGfxCfg         = kv["deGfxCfg"].empty() ? "none" : kv["deGfxCfg"];
        r.deMmDev          = kv["deMmDev"].empty() ? "none" : kv["deMmDev"];
        r.deHome           = kv["deHome"].empty() ? "none" : kv["deHome"];
        r.deUefi           = kv["deUefi"].empty() ? "none" : kv["deUefi"];
        r.deCert           = kv["deCert"].empty() ? "none" : kv["deCert"];
        r.dePwr            = kv["dePwr"].empty() ? "none" : kv["dePwr"];
        r.deNtObj          = kv["deNtObj"].empty() ? "none" : kv["deNtObj"];
        r.deDhcp           = kv["deDhcp"].empty() ? "none" : kv["deDhcp"];
        r.osSid            = kv["osSid"].empty() ? "none" : kv["osSid"];
        r.osDirBirth       = kv["osDirBirth"].empty() ? "none" : kv["osDirBirth"];
        r.osGuidDeep       = kv["osGuidDeep"].empty() ? "none" : kv["osGuidDeep"];
        r.osCbsWmi         = kv["osCbsWmi"].empty() ? "none" : kv["osCbsWmi"];
        r.osProfBirth      = kv["osProfBirth"].empty() ? "none" : kv["osProfBirth"];
        r.routerSil        = kv["routerSil"].empty() ? "none" : kv["routerSil"];
        r.ja4Trans         = kv["ja4Trans"].empty() ? "none" : kv["ja4Trans"];
        r.busPhys          = kv["busPhys"].empty() ? "none" : kv["busPhys"];
        r.v11GpuPuf        = kv["v11GpuPuf"].empty() ? "none" : kv["v11GpuPuf"];
        r.v11CpuMcu        = kv["v11CpuMcu"].empty() ? "none" : kv["v11CpuMcu"];
        r.v11CoreMtx       = kv["v11CoreMtx"].empty() ? "none" : kv["v11CoreMtx"];
        r.v11SmbStr        = kv["v11SmbStr"].empty() ? "none" : kv["v11SmbStr"];
        r.v11AcpiFw        = kv["v11AcpiFw"].empty() ? "none" : kv["v11AcpiFw"];
        r.v11TpmCap        = kv["v11TpmCap"].empty() ? "none" : kv["v11TpmCap"];
        r.v11DispCol       = kv["v11DispCol"].empty() ? "none" : kv["v11DispCol"];
        r.v11BtRad         = kv["v11BtRad"].empty() ? "none" : kv["v11BtRad"];
        r.v11PcieSub       = kv["v11PcieSub"].empty() ? "none" : kv["v11PcieSub"];
        r.v11MultiDrv      = kv["v11MultiDrv"].empty() ? "none" : kv["v11MultiDrv"];
        r.v11Duid          = kv["v11Duid"].empty() ? "none" : kv["v11Duid"];
        r.v11NetGrv        = kv["v11NetGrv"].empty() ? "none" : kv["v11NetGrv"];
        r.v11DrvStr        = kv["v11DrvStr"].empty() ? "none" : kv["v11DrvStr"];
        r.v11CbsSrv        = kv["v11CbsSrv"].empty() ? "none" : kv["v11CbsSrv"];

        if (r.status == "CLEAN" && ttlSec > 0 && nowEpoch > r.seenEpoch && (nowEpoch - r.seenEpoch) > ttlSec) {
            outPruned++;
            continue;
        }
        if (r.status == "BANNED" && cooldownSec > 0 && nowEpoch > r.seenEpoch && (nowEpoch - r.seenEpoch) > cooldownSec) {
            r.status = "COOLDOWN_CLEARED";
            outCooledDown++;
        }
        out.push_back(std::move(r));
    }
    return out;
}

void SaveDb(const std::string& dbPath, const std::vector<HardwareRecord>& db) {
    std::ofstream f(dbPath, std::ios::trunc);
    f << "# KRY Persistent Salted Hardware Graph & Ban Database (No Raw PII Stored)\n";
    for (const auto& r : db) {
        f << "account=" << r.accountId
          << " status=" << r.status
          << " reason=" << (r.banReason.empty() ? "NONE" : r.banReason)
          << " seen=" << r.seenEpoch
          << " tpmEk=" << r.tpmEkHash
          << " tpmPubH=" << r.tpmAttestPubHash
          << " uuid=" << r.sysUuidHash
          << " dimm=" << r.dimmHash
          << " cpu=" << r.cpuHash
          << " gpu=" << r.gpuHash
          << " disk=" << r.diskHash
          << " mac=" << r.permMacHash
          << " edid=" << r.edidHash
          << " gw=" << r.gatewayMacHash
          << " usbaudio=" << r.usbAudioHash
          << " ghostUsb=" << r.ghostUsbHash
          << " gpuSkew=" << r.gpuSkewHash
          << " ddcVblank=" << r.ddcVblankHash
          << " nvmeGeom=" << r.nvmeGeomHash
          << " cpuTopo=" << r.cpuTopoHash
          << " roomRadio=" << r.roomRadioHash
          << " usnLayout=" << r.usnLayoutHash
          << " lanArp=" << r.lanArpHash
          << " ipv6Pfx=" << r.ipv6PrefixHash
          << " acpiSil=" << r.acpiHash
          << " dispTim=" << r.dispTimingHash
          << " usbPortGeo=" << r.usbPortGeoHash
          << " underVpnLan=" << r.underVpnLanHash
          << " pcr02=" << r.pcr02FwHash
          << " gpuCurve=" << r.gpuCurveHash
          << " puf4=" << r.siliconPufHash
          << " birthFossil=" << r.osBirthFossilHash
          << " pcieTopo=" << r.pcieTopoHash
          << " acpiDir=" << r.acpiTableDirHash
          << " cpuMicro=" << r.cpuMicroArchHash
          << " hidFleet=" << r.hidFleetHash
          << " audioHw=" << r.audioHardwareHash
          << " dispPhys=" << r.displayPhysHash
          << " volLay=" << r.volumeLayoutHash
          << " fontLoc=" << r.osLocaleFontHash
          << " devLedger=" << r.devLedgerTokens
          << " pcieCnt=" << r.pcieCnt
          << " acpiBytes=" << r.acpiBytes
          << " hidCnt=" << r.hidCnt
          << " audCnt=" << r.audCnt
          << " ramMb=" << r.ramMb
          << " diskGb=" << r.diskGb
          << " gpuPpm=" << std::fixed << std::setprecision(1) << r.gpuPpm
          << " audPpm=" << r.audPpm
          << " vbPpm=" << r.vbPpm
          << " smtNs=" << r.smtNs
          << " ccdNs=" << r.ccdNs
          << " ekPin=" << r.ekCertPinned
          << " smartHrs=" << r.smartHours
          << " pcr1=" << r.pcr1Hash
          << " resetCnt=" << r.tpmResetCount
          << " graph=" << r.graphHash
          << " subnet=" << (r.subnetHash.empty() ? "none" : r.subnetHash)
          << " dramHash=" << r.dramHash
          << " nvmeCurve=" << r.nvmeCurve
          << " bio24=" << r.bioVecStr
          << " bioStab=" << std::fixed << std::setprecision(2) << r.bioStab
          << " dnaCls=" << r.spooferDnaCls
          << " dnaProb=" << std::fixed << std::setprecision(3) << r.spooferDnaProb
          << " deGpuVf=" << r.deGpuVf << " deCpuHyb=" << r.deCpuHyb << " deAudJk=" << r.deAudJk
          << " deGfxCfg=" << r.deGfxCfg << " deMmDev=" << r.deMmDev << " deHome=" << r.deHome
          << " deUefi=" << r.deUefi << " deCert=" << r.deCert << " dePwr=" << r.dePwr
          << " deNtObj=" << r.deNtObj << " deDhcp=" << r.deDhcp
          << " osSid=" << r.osSid << " osDirBirth=" << r.osDirBirth
          << " osGuidDeep=" << r.osGuidDeep << " osCbsWmi=" << r.osCbsWmi
          << " osProfBirth=" << r.osProfBirth
          << " routerSil=" << r.routerSil << " ja4Trans=" << r.ja4Trans
          << " busPhys=" << r.busPhys
          << " v11GpuPuf=" << r.v11GpuPuf << " v11CpuMcu=" << r.v11CpuMcu << " v11CoreMtx=" << r.v11CoreMtx
          << " v11SmbStr=" << r.v11SmbStr << " v11AcpiFw=" << r.v11AcpiFw << " v11TpmCap=" << r.v11TpmCap
          << " v11DispCol=" << r.v11DispCol << " v11BtRad=" << r.v11BtRad << " v11PcieSub=" << r.v11PcieSub
          << " v11MultiDrv=" << r.v11MultiDrv << " v11Duid=" << r.v11Duid << " v11NetGrv=" << r.v11NetGrv
          << " v11DrvStr=" << r.v11DrvStr << " v11CbsSrv=" << r.v11CbsSrv << "\n";
    }
}

void UpsertRecord(std::vector<HardwareRecord>& db, const HardwareRecord& rec) {
    for (auto& e : db) {
        if (e.accountId == rec.accountId) {
            bool wasBanned = (e.status == "BANNED");
            std::string prevReason = e.banReason;
            e = rec;
            if (wasBanned && e.status != "BANNED") {
                e.status = "BANNED";
                e.banReason = prevReason;
            }
            return;
        }
    }
    db.push_back(rec);
}

ServerFuzzyVerdict ComputeServerFuzzy(const HardwareRecord& live, const HardwareRecord& banned) {
    ServerFuzzyVerdict v;
    std::vector<std::string> tags;
    auto eq = [](const std::string& a, const std::string& b) {
        return !a.empty() && a != "none" && a == b;
    };

    if (eq(live.tpmEkHash, banned.tpmEkHash))           { v.score += 30; v.strongMatches++; v.tpmMatched = true; tags.push_back("STRONG:TPM_EK"); }
    if (eq(live.permMacHash, banned.permMacHash))       { v.score += 18; v.strongMatches++; tags.push_back("STRONG:PERM_MAC"); }
    if (eq(live.diskHash, banned.diskHash))             { v.score += 16; v.strongMatches++; tags.push_back("STRONG:DISK"); }
    if (eq(live.sysUuidHash, banned.sysUuidHash))       { v.score += 14; v.strongMatches++; tags.push_back("STRONG:UUID"); }
    if (eq(live.edidHash, banned.edidHash))             { v.score += 10; v.strongMatches++; tags.push_back("STRONG:EDID"); }
    if (eq(live.gatewayMacHash, banned.gatewayMacHash)) { v.score += 8;  v.strongMatches++; tags.push_back("STRONG:GW_MAC"); }
    if (eq(live.ghostUsbHash, banned.ghostUsbHash))     { v.score += 9;  v.strongMatches++; tags.push_back("STRONG:GHOST_USB"); }
    if (eq(live.nvmeGeomHash, banned.nvmeGeomHash))     { v.score += 8;  v.strongMatches++; tags.push_back("STRONG:NVME_GEOM"); }
    if (eq(live.roomRadioHash, banned.roomRadioHash))   { v.score += 8;  v.strongMatches++; tags.push_back("STRONG:ROOM_RADIO"); }
    if (eq(live.ddcVblankHash, banned.ddcVblankHash))   { v.score += 6;  v.strongMatches++; tags.push_back("STRONG:DDC_VBLANK"); }
    if (eq(live.usnLayoutHash, banned.usnLayoutHash))   { v.score += 8;  v.strongMatches++; tags.push_back("STRONG:USN_MFT_LAYOUT"); }
    if (eq(live.lanArpHash, banned.lanArpHash))         { v.score += 8;  v.strongMatches++; tags.push_back("STRONG:LAN_ARP"); }
    if (eq(live.ipv6PrefixHash, banned.ipv6PrefixHash)) { v.score += 6;  v.strongMatches++; tags.push_back("STRONG:IPV6_PFX"); }

    bool edidMatch    = eq(live.edidHash, banned.edidHash);
    bool dimmMatch    = eq(live.dimmHash, banned.dimmHash);
    bool gpuSkewMatch = eq(live.gpuSkewHash, banned.gpuSkewHash);

    if (dimmMatch)                                      { v.score += 8; v.strongMatches++; tags.push_back("STRONG:DIMM_SN"); }
    if (eq(live.gpuHash, banned.gpuHash))               { v.score += 3; tags.push_back("weak:GPU"); }
    if (gpuSkewMatch)                                   { v.score += 5; tags.push_back("weak:GPU_SKEW"); }
    if (eq(live.cpuTopoHash, banned.cpuTopoHash))       { v.score += 4; tags.push_back("weak:CPU_TOPO"); }
    if (eq(live.acpiHash, banned.acpiHash))             { v.score += 4; tags.push_back("weak:ACPI_MCFG"); }
    if (eq(live.dispTimingHash, banned.dispTimingHash)) { v.score += 3; tags.push_back("weak:DISP_TIMING"); }
    if (eq(live.usbAudioHash, banned.usbAudioHash))     { v.score += 3; tags.push_back("weak:USB_AUDIO"); }
    if (eq(live.cpuHash, banned.cpuHash))               { v.score += 2; tags.push_back("weak:CPU"); }
    if (eq(live.pcr1Hash, banned.pcr1Hash))             { v.score += 2; tags.push_back("weak:PCR1"); }
    if (eq(live.usbPortGeoHash, banned.usbPortGeoHash)) { v.score += 2; tags.push_back("weak:USB_PORT_GEO"); }
    if (eq(live.underVpnLanHash, banned.underVpnLanHash)){ v.score += 4; tags.push_back("weak:UNDER_VPN_LAN_OUI"); }
    if (eq(live.pcr02FwHash, banned.pcr02FwHash))       { v.score += 3; tags.push_back("weak:PCR02_FW"); }
    if (eq(live.gpuCurveHash, banned.gpuCurveHash))     { v.score += 2; tags.push_back("weak:GPU_MULTI_CURVE"); }
    if (eq(live.siliconPufHash, banned.siliconPufHash)) { v.score += 14; v.strongMatches++; tags.push_back("STRONG:PUF_4CRYSTAL"); }
    if (eq(live.osBirthFossilHash, banned.osBirthFossilHash)) { v.score += 8; tags.push_back("weak:OS_BIRTH_FOSSIL"); }

    int siliconPairHits = (edidMatch ? 1 : 0) + (dimmMatch ? 1 : 0) + (gpuSkewMatch ? 1 : 0);
    if (!v.tpmMatched && live.tpmResetCount > banned.tpmResetCount && siliconPairHits >= 2) {
        v.score += 15;
        v.strongMatches++;
        tags.push_back("STRONG:TPM_RESET_SILICON_ESCALATION");
    }

    if (v.score > 100) v.score = 100;
    v.linked = (v.tpmMatched && v.score >= 50) || (v.strongMatches >= 2 && v.score >= 60) || (v.strongMatches >= 3 && v.score >= 48);

    std::ostringstream oss;
    for (size_t i = 0; i < tags.size(); ++i) {
        if (i) oss << "+";
        oss << tags[i];
    }
    v.matchedTags = oss.str();
    return v;
}

OsResidualMatch ComputeOsInstallResidualMatch(const HardwareRecord& live, const HardwareRecord& banned) {
    OsResidualMatch m;
    std::vector<std::string> t;
    auto eq = [](const std::string& a, const std::string& b) {
        return !a.empty() && a != "none" && a == b;
    };
    if (eq(live.osSid, banned.osSid))             { m.score += 45; m.matches++; t.push_back("OS_MACHINE_SID"); }
    if (eq(live.osDirBirth, banned.osDirBirth))   { m.score += 35; m.matches++; t.push_back("OS_DIR_100NS_BIRTH"); }
    if (eq(live.osGuidDeep, banned.osGuidDeep))   { m.score += 30; m.matches++; t.push_back("OS_DEEP_GUIDS"); }
    if (eq(live.osCbsWmi, banned.osCbsWmi))       { m.score += 25; m.matches++; t.push_back("OS_CBS_WMI_BIRTH"); }
    if (eq(live.osProfBirth, banned.osProfBirth)) { m.score += 20; m.matches++; t.push_back("OS_MACHINEKEYS_PROF"); }
    if (eq(live.v11Duid, banned.v11Duid))         { m.score += 35; m.matches++; t.push_back("OS_DHCPV6_DUID_LLT"); }
    if (eq(live.v11DrvStr, banned.v11DrvStr))     { m.score += 25; m.matches++; t.push_back("OS_DRIVERSTORE_FOSSIL"); }
    if (eq(live.v11CbsSrv, banned.v11CbsSrv))     { m.score += 20; m.matches++; t.push_back("OS_CBS_SERVICING"); }
    if (eq(live.v11NetGrv, banned.v11NetGrv))     { m.score += 15; m.matches++; t.push_back("OS_NET_GRAVEYARD"); }
    if (m.score > 100) m.score = 100;
    // Requires >= 2 independent immutable OS-birth anchors (or MachineSID + any 1 other -> score >= 65)
    m.linked = (m.matches >= 2 && m.score >= 55);
    std::ostringstream oss;
    for (size_t i = 0; i < t.size(); ++i) {
        if (i) oss << "+";
        oss << t[i];
    }
    m.tags = oss.str();
    return m;
}

bool RecvLine(SOCKET s, std::string& out) {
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

void SendLine(SOCKET s, const std::string& msg) {
    std::string line = msg + "\n";
    send(s, line.c_str(), static_cast<int>(line.size()), 0);
}

std::string ComputeExpectedActivePhysResp(uint64_t physSeed, const std::string& dramHash, const std::string& nvmeHash) {
    uint32_t stride   = static_cast<uint32_t>(128u + ((physSeed >> 8) % 512u)) | 1u;
    uint32_t coreMask = static_cast<uint32_t>(1u << (physSeed % 4u));
    std::ostringstream hexSeed;
    hexSeed << std::hex << std::setw(16) << std::setfill('0') << physSeed;
    std::ostringstream msg;
    msg << "ACT_SIL_V5|" << hexSeed.str() << "|" << stride << "|" << coreMask << "|" << dramHash << "|" << nvmeHash;
    return kry::Sha256HexStr(msg.str()).substr(0, 24);
}

std::vector<float> ParseCsvFloats(const std::string& s, size_t expected) {
    std::vector<float> out;
    if (s.empty() || s == "none") return out;
    std::istringstream iss(s);
    std::string tok;
    while (std::getline(iss, tok, ',') && out.size() < expected) {
        try { out.push_back(std::stof(tok)); } catch (...) { out.push_back(0.0f); }
    }
    return out;
}

bool BuildBioPair26(const std::string& liveBioStr, double liveStab,
                    const std::string& bannedBioStr, double bannedStab,
                    std::array<float, 26>& out26) {
    auto a = ParseCsvFloats(liveBioStr, 24);
    auto b = ParseCsvFloats(bannedBioStr, 24);
    if (a.size() != 24 || b.size() != 24) return false;
    double dot = 0.0, na = 0.0, nb = 0.0;
    for (size_t i = 0; i < 24; ++i) {
        out26[i] = static_cast<float>(std::exp(-std::fabs(static_cast<double>(a[i] - b[i])) / 0.10));
        dot += static_cast<double>(a[i]) * static_cast<double>(b[i]);
        na  += static_cast<double>(a[i]) * static_cast<double>(a[i]);
        nb  += static_cast<double>(b[i]) * static_cast<double>(b[i]);
    }
    out26[24] = static_cast<float>((std::min)(liveStab, bannedStab));
    out26[25] = static_cast<float>(dot / (std::sqrt(na) * std::sqrt(nb) + 1e-6));
    return true;
}

std::map<std::string, double> LoadSprtLedger(const std::string& path) {
    std::map<std::string, double> out;
    std::ifstream f(path);
    std::string line;
    while (std::getline(f, line)) {
        if (line.empty() || line[0] == '#') continue;
        auto kv = ParseKv(line);
        if (!kv["account"].empty() && !kv["llr"].empty()) {
            out[kv["account"]] = std::stod(kv["llr"]);
        }
    }
    return out;
}

void SaveSprtLedger(const std::string& path, const std::map<std::string, double>& m) {
    std::ofstream f(path, std::ios::trunc);
    f << "# KRY Persistent Bayesian SPRT Log-Likelihood Ratio Ledger\n";
    for (const auto& kv : m) {
        f << "account=" << kv.first << " llr=" << std::fixed << std::setprecision(3) << kv.second << "\n";
    }
}

std::string JsonEscape(const std::string& s) {
    std::string o;
    o.reserve(s.size() + 8);
    for (char c : s) {
        if (c == '"' || c == '\\') { o.push_back('\\'); o.push_back(c); }
        else if (c == '\n') o += "\\n";
        else if (c == '\r') o += "\\r";
        else if (static_cast<unsigned char>(c) >= 0x20) o.push_back(c);
    }
    return o;
}

std::string AppendSpoofIncidentLog(const std::string& logPath,
                                   const std::string& privacySalt,
                                   const std::string& verdictTag,
                                   const std::string& account,
                                   const std::string& serverReasons,
                                   const std::string& localReasons,
                                   int fuzzyScore,
                                   int strongMatches,
                                   const std::string& matchedTags,
                                   int legacyDrv,
                                   const HardwareRecord& rec) {
    uint64_t ep = static_cast<uint64_t>(std::time(nullptr));
    std::string seed = account + "|" + std::to_string(ep) + "|" + serverReasons + "|" + rec.graphHash;
    std::string idMac = kry::HmacSha256HexStr(privacySalt, seed).substr(0, 10);
    std::string incId = "KRYINC-" + std::to_string(ep) + "-" + idMac;

    if (!logPath.empty()) {
        std::ofstream lf(logPath, std::ios::app);
        if (lf.is_open()) {
            lf << "{\"incidentId\":\"" << JsonEscape(incId) << "\""
               << ",\"epoch\":" << ep
               << ",\"verdict\":\"" << JsonEscape(verdictTag) << "\""
               << ",\"account\":\"" << JsonEscape(account) << "\""
               << ",\"linkedToBan\":false"
               << ",\"fuzzyScore\":" << fuzzyScore
               << ",\"strongMatches\":" << strongMatches
               << ",\"matchedTags\":\"" << JsonEscape(matchedTags.empty() ? "none" : matchedTags) << "\""
               << ",\"serverSpoofReasons\":\"" << JsonEscape(serverReasons.empty() ? "none" : serverReasons) << "\""
               << ",\"clientSpoofReasons\":\"" << JsonEscape(localReasons.empty() ? "none" : localReasons) << "\""
               << ",\"legacyByovdDrivers\":" << legacyDrv
               << ",\"ekCaPinned\":" << rec.ekCertPinned
               << ",\"tpmPubHash\":\"" << JsonEscape(rec.tpmAttestPubHash) << "\""
               << ",\"acpiSilhouette\":\"" << JsonEscape(rec.acpiHash) << "\""
               << ",\"usnMftLayout\":\"" << JsonEscape(rec.usnLayoutHash) << "\""
               << ",\"subnetHash\":\"" << JsonEscape(rec.subnetHash) << "\"}\n";
        }
    }
    return incId;
}


std::vector<std::string> SplitCsvTokens(const std::string& csv) {
    std::vector<std::string> out;
    if (csv.empty() || csv == "none") return out;
    std::istringstream iss(csv);
    std::string tok;
    while (std::getline(iss, tok, ',')) {
        if (!tok.empty() && tok != "none") out.push_back(tok);
    }
    return out;
}

std::map<std::string, DeviceLedgerEntry> LoadDeviceLedger(const std::string& path) {
    std::map<std::string, DeviceLedgerEntry> ledger;
    std::ifstream f(path);
    std::string line;
    while (std::getline(f, line)) {
        if (line.empty() || line[0] == '#') continue;
        auto kv = ParseKv(line);
        if (kv["key"].empty()) continue;
        DeviceLedgerEntry e;
        e.deviceKey    = kv["key"];
        e.devClass     = kv["cls"];
        e.codeCapable  = (kv["codeCap"] == "1");
        e.trustScore   = kv["trust"].empty() ? 100 : std::stoi(kv["trust"]);
        e.banCount     = kv["bans"].empty() ? 0 : std::stoi(kv["bans"]);
        e.lastBanEpoch = kv["epoch"].empty() ? 0ULL : std::strtoull(kv["epoch"].c_str(), nullptr, 10);
        e.originBanAcc = kv["origin"];
        ledger[e.deviceKey] = std::move(e);
    }
    return ledger;
}

void SaveDeviceLedger(const std::string& path, const std::map<std::string, DeviceLedgerEntry>& ledger) {
    std::ofstream f(path, std::ios::trunc);
    f << "# KRY Global Per-Device Reputation Ledger (Code-Capable & Unique Hardware Trust Scores)\n";
    for (const auto& [k, e] : ledger) {
        f << "key=" << e.deviceKey << " cls=" << e.devClass << " codeCap=" << (e.codeCapable ? 1 : 0)
          << " trust=" << e.trustScore << " bans=" << e.banCount << " epoch=" << e.lastBanEpoch
          << " origin=" << (e.originBanAcc.empty() ? "none" : e.originBanAcc) << "\n";
    }
}

void TaintDevicesForBan(std::map<std::string, DeviceLedgerEntry>& ledger,
                        const std::string& ledgerPath,
                        const HardwareRecord& rec,
                        const std::string& originAcc) {
    auto toks = SplitCsvTokens(rec.devLedgerTokens);
    uint64_t nowEp = static_cast<uint64_t>(std::time(nullptr));
    for (const auto& t : toks) {
        auto p1 = t.find(':');
        auto p2 = (p1 == std::string::npos) ? std::string::npos : t.find(':', p1 + 1);
        std::string cls = (p1 == std::string::npos) ? "DEV" : t.substr(0, p1);
        bool codeCap = (p1 != std::string::npos && p2 != std::string::npos && t.substr(p1 + 1, p2 - p1 - 1) == "1");
        auto& e = ledger[t];
        e.deviceKey = t;
        e.devClass = cls;
        e.codeCapable = codeCap;
        e.banCount++;
        e.trustScore = (std::max)(0, (e.banCount >= 2 ? 0 : (codeCap ? 10 : 25)));
        e.lastBanEpoch = nowEp;
        e.originBanAcc = originAcc.empty() ? rec.accountId : originAcc;
    }
    if (!toks.empty()) SaveDeviceLedger(ledgerPath, ledger);
}

DeviceLedgerAudit AuditDeviceLedgerOverlap(const std::map<std::string, DeviceLedgerEntry>& ledger,
                                           const std::string& devTokensCsv) {
    DeviceLedgerAudit res;
    auto toks = SplitCsvTokens(devTokensCsv);
    for (const auto& t : toks) {
        auto it = ledger.find(t);
        if (it == ledger.end() || it->second.banCount <= 0) continue;
        res.taintedTotal++;
        if (it->second.codeCapable) res.taintedCodeCap++;
        if (it->second.trustScore < res.minDeviceTrust) res.minDeviceTrust = it->second.trustScore;
        if (res.originBanAcc.empty()) res.originBanAcc = it->second.originBanAcc;
        if (!res.matchedClasses.empty()) res.matchedClasses += "+";
        res.matchedClasses += it->second.devClass;
    }
    return res;
}

std::array<float, 64> BuildReIdPairVector(const HardwareRecord& live,
                                          const HardwareRecord& banned,
                                          int taintedCodeCap,
                                          int taintedTotal) {
    std::array<float, 64> v{};
    auto eq = [](const std::string& a, const std::string& b) -> float {
        return (!a.empty() && a != "none" && a == b) ? 1.0f : 0.0f;
    };
    v[0]  = eq(live.tpmEkHash, banned.tpmEkHash);
    v[1]  = eq(live.permMacHash, banned.permMacHash);
    v[2]  = eq(live.diskHash, banned.diskHash);
    v[3]  = eq(live.sysUuidHash, banned.sysUuidHash);
    v[4]  = eq(live.edidHash, banned.edidHash);
    v[5]  = eq(live.gatewayMacHash, banned.gatewayMacHash);
    v[6]  = eq(live.ghostUsbHash, banned.ghostUsbHash);
    v[7]  = eq(live.nvmeGeomHash, banned.nvmeGeomHash);
    v[8]  = eq(live.roomRadioHash, banned.roomRadioHash);
    v[9]  = eq(live.ddcVblankHash, banned.ddcVblankHash);
    v[10] = eq(live.usnLayoutHash, banned.usnLayoutHash);
    v[11] = eq(live.lanArpHash, banned.lanArpHash);
    v[12] = eq(live.ipv6PrefixHash, banned.ipv6PrefixHash);
    v[13] = eq(live.dimmHash, banned.dimmHash);
    v[14] = eq(live.gpuSkewHash, banned.gpuSkewHash);
    v[15] = eq(live.pcieTopoHash, banned.pcieTopoHash);
    v[16] = eq(live.acpiTableDirHash, banned.acpiTableDirHash);
    v[17] = eq(live.hidFleetHash, banned.hidFleetHash);
    v[18] = eq(live.audioHardwareHash, banned.audioHardwareHash);
    v[19] = eq(live.siliconPufHash, banned.siliconPufHash);

    v[20] = eq(live.displayPhysHash, banned.displayPhysHash);
    v[21] = eq(live.volumeLayoutHash, banned.volumeLayoutHash);
    v[22] = eq(live.osLocaleFontHash, banned.osLocaleFontHash);
    v[23] = eq(live.cpuMicroArchHash, banned.cpuMicroArchHash);
    v[24] = eq(live.osBirthFossilHash, banned.osBirthFossilHash);
    v[25] = eq(live.gpuHash, banned.gpuHash);

    auto simExp = [](double a, double b, double scale) -> float {
        return static_cast<float>(std::exp(-std::fabs(a - b) / scale));
    };
    v[26] = simExp(live.gpuPpm, banned.gpuPpm, 80.0);
    v[27] = simExp(live.audPpm, banned.audPpm, 80.0);
    v[28] = simExp(live.vbPpm,  banned.vbPpm,  60.0);
    v[29] = (live.smtNs > 0.1 && banned.smtNs > 0.1) ? simExp(live.smtNs, banned.smtNs, 4.0) : 0.5f;
    v[30] = (live.ccdNs > 0.1 && banned.ccdNs > 0.1) ? simExp(live.ccdNs, banned.ccdNs, 6.0) : 0.5f;
    double pcieDiff = std::fabs(static_cast<double>(live.pcieCnt - banned.pcieCnt)) / 5.0 +
                      std::fabs(static_cast<double>(live.acpiBytes) - static_cast<double>(banned.acpiBytes)) / 2048.0;
    v[31] = static_cast<float>(std::exp(-pcieDiff));
    double periphDiff = std::fabs(static_cast<double>(live.hidCnt - banned.hidCnt)) / 3.0 +
                        std::fabs(static_cast<double>(live.audCnt - banned.audCnt)) / 2.0;
    v[32] = static_cast<float>(std::exp(-periphDiff));
    double memDiff = std::fabs(static_cast<double>(live.ramMb) - static_cast<double>(banned.ramMb)) / 8192.0 +
                     std::fabs(static_cast<double>(live.diskGb) - static_cast<double>(banned.diskGb)) / 256.0;
    v[33] = static_cast<float>(std::exp(-memDiff));
    v[34] = (std::min)(1.0f, static_cast<float>(taintedCodeCap) / 5.0f);
    v[35] = (std::min)(1.0f, static_cast<float>(taintedTotal) / 6.0f);
    // Anti-Spoofing 6.0: 12 Deep-Earth Anchors [36..47]
    v[36] = eq(live.deGpuVf,  banned.deGpuVf);
    v[37] = eq(live.deCpuHyb, banned.deCpuHyb);
    v[38] = eq(live.deAudJk,  banned.deAudJk);
    v[39] = eq(live.deGfxCfg, banned.deGfxCfg);
    v[40] = eq(live.deMmDev,  banned.deMmDev);
    v[41] = eq(live.deHome,   banned.deHome);
    v[42] = eq(live.deUefi,   banned.deUefi);
    v[43] = eq(live.deCert,   banned.deCert);
    v[44] = eq(live.dePwr,    banned.dePwr);
    v[45] = eq(live.deNtObj,  banned.deNtObj);
    v[46] = eq(live.deDhcp,   banned.deDhcp);
    v[47] = (eq(live.dramHash, banned.dramHash) > 0.5f || eq(live.nvmeCurve, banned.nvmeCurve) > 0.5f) ? 1.0f : 0.0f;
    // Anti-Spoofing 11.0 Silicon Abyss & OS Archaeology [48..63]
    v[48] = eq(live.v11GpuPuf,   banned.v11GpuPuf);
    v[49] = eq(live.v11CpuMcu,   banned.v11CpuMcu);
    v[50] = eq(live.v11CoreMtx,  banned.v11CoreMtx);
    v[51] = eq(live.v11SmbStr,   banned.v11SmbStr);
    v[52] = eq(live.v11AcpiFw,   banned.v11AcpiFw);
    v[53] = eq(live.v11TpmCap,   banned.v11TpmCap);
    v[54] = eq(live.v11DispCol,  banned.v11DispCol);
    v[55] = eq(live.v11BtRad,    banned.v11BtRad);
    v[56] = eq(live.v11PcieSub,  banned.v11PcieSub);
    v[57] = eq(live.v11MultiDrv, banned.v11MultiDrv);
    v[58] = eq(live.v11Duid,     banned.v11Duid);
    v[59] = eq(live.v11NetGrv,   banned.v11NetGrv);
    v[60] = eq(live.v11DrvStr,   banned.v11DrvStr);
    v[61] = eq(live.v11CbsSrv,   banned.v11CbsSrv);
    // Stratum 0/1/2 Unique Physical Hardware Overlap (GPU PUF + Core Matrix + Colorimetry + BT + PCIe SUBSYS + MultiDrive)
    v[62] = (v[48] + v[50] + v[54] + v[55] + v[56] + v[57]) / 6.0f;
    // Stratum 3 Un-Cleanable OS Archaeology Overlap (Dhcpv6DUID + NetGraveyard + DriverStore + CBS)
    v[63] = (v[58] + v[59] + v[60] + v[61]) / 4.0f;
    return v;
}

int CascadeBanAndResetCooldown(std::vector<HardwareRecord>& db,
                               std::map<std::string, DeviceLedgerEntry>& devLedger,
                               const std::string& dbPath,
                               const std::string& devLedgerPath,
                               HardwareRecord& offenderRec,
                               const std::string& originAcc,
                               const std::string& reason,
                               uint64_t cooldownDays) {
    uint64_t nowEp = static_cast<uint64_t>(std::time(nullptr));
    offenderRec.seenEpoch = nowEp;
    offenderRec.status = "BANNED";
    offenderRec.banReason = reason;
    UpsertRecord(db, offenderRec);

    int cascadedResetCount = 0;
    for (auto& oldRec : db) {
        if (oldRec.accountId == offenderRec.accountId) continue;
        bool sameOrigin = (!originAcc.empty() && oldRec.accountId == originAcc);
        auto fv = ComputeServerFuzzy(offenderRec, oldRec);
        if (sameOrigin || (fv.linked && fv.strongMatches >= 2)) {
            oldRec.seenEpoch = nowEp; // Reset ban cooldown back to Day 0 across entire cluster!
            if (oldRec.status != "BANNED") {
                oldRec.status = "BANNED";
                oldRec.banReason = "CASCADE_CLUSTER_BAN(via=" + offenderRec.accountId + ",origin=" + originAcc + ")";
            }
            TaintDevicesForBan(devLedger, devLedgerPath, oldRec, originAcc.empty() ? offenderRec.accountId : originAcc);
            cascadedResetCount++;
        }
    }
    TaintDevicesForBan(devLedger, devLedgerPath, offenderRec, originAcc.empty() ? offenderRec.accountId : originAcc);
    SaveDb(dbPath, db);
    (void)cooldownDays;
    return cascadedResetCount;
}

std::string JsonEsc(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 4);
    for (char c : s) {
        if (c == '"' || c == '\\') { out.push_back('\\'); out.push_back(c); }
        else if (static_cast<unsigned char>(c) >= 32) out.push_back(c);
    }
    return out;
}

// Permanent, non-expiring compact Machine Dossier (Machine Identity Passport)
// Preserves every unique salted anchor across all 8 generations (Core HW, Silicon Physics,
// Deep-Earth 6.0, Scorched-OS 6.5, Quantum Bus & Router 7.5, Bio24, Device Ledger) forever!
void AppendPermanentMachineDossier(const std::string& dossierPath,
                                   const HardwareRecord& r,
                                   int trustScore,
                                   double sprtLlr) {
    if (dossierPath.empty() || r.accountId.empty()) return;
    std::string dossierId = "KRYM-" + kry::Sha256HexStr(
        r.tpmEkHash + "|" + r.pcieTopoHash + "|" + r.osSid).substr(0, 14);
    std::ofstream f(dossierPath, std::ios::app);
    if (!f.is_open()) return;
    f << "{"
      << "\"dossierId\":\"" << dossierId << "\","
      << "\"humanId\":\"" << JsonEsc(r.humanId) << "\","
      << "\"meta\":{\"account\":\"" << JsonEsc(r.accountId) << "\",\"status\":\"" << JsonEsc(r.status)
      << "\",\"reason\":\"" << JsonEsc(r.banReason.empty() ? "NONE" : r.banReason)
      << "\",\"seenEpoch\":" << r.seenEpoch << ",\"trustScore\":" << trustScore
      << ",\"sprtLlr\":" << std::fixed << std::setprecision(2) << sprtLlr
      << ",\"spooferDna\":\"" << JsonEsc(r.spooferDnaCls) << "\",\"spooferDnaProb\":" << std::setprecision(3) << r.spooferDnaProb << "},"
      << "\"coreHardware\":{\"tpmEk\":\"" << JsonEsc(r.tpmEkHash) << "\",\"tpmPub\":\"" << JsonEsc(r.tpmAttestPubHash)
      << "\",\"ekPinned\":" << r.ekCertPinned << ",\"tpmResets\":" << r.tpmResetCount
      << ",\"sysUuid\":\"" << JsonEsc(r.sysUuidHash) << "\",\"dimm\":\"" << JsonEsc(r.dimmHash)
      << "\",\"cpu\":\"" << JsonEsc(r.cpuHash) << "\",\"gpu\":\"" << JsonEsc(r.gpuHash)
      << "\",\"disk\":\"" << JsonEsc(r.diskHash) << "\",\"permMac\":\"" << JsonEsc(r.permMacHash)
      << "\",\"edid\":\"" << JsonEsc(r.edidHash) << "\",\"graph\":\"" << JsonEsc(r.graphHash) << "\"},"
      << "\"siliconPhysics\":{\"puf4\":\"" << JsonEsc(r.siliconPufHash)
      << "\",\"gpuPpm\":" << std::setprecision(1) << r.gpuPpm << ",\"audPpm\":" << r.audPpm << ",\"vbPpm\":" << r.vbPpm
      << ",\"smtNs\":" << r.smtNs << ",\"ccdNs\":" << r.ccdNs
      << ",\"dram\":\"" << JsonEsc(r.dramHash) << "\",\"nvmeCurve\":\"" << JsonEsc(r.nvmeCurve)
      << "\",\"busPhys\":\"" << JsonEsc(r.busPhys) << "\",\"gpuVf\":\"" << JsonEsc(r.deGpuVf)
      << "\",\"cpuHyb\":\"" << JsonEsc(r.deCpuHyb) << "\",\"gpuSkew\":\"" << JsonEsc(r.gpuSkewHash)
      << "\",\"gpuCurve\":\"" << JsonEsc(r.gpuCurveHash) << "\"},"
      << "\"topology\":{\"pcieTopo\":\"" << JsonEsc(r.pcieTopoHash) << "\",\"pcieCnt\":" << r.pcieCnt
      << ",\"acpiDir\":\"" << JsonEsc(r.acpiTableDirHash) << "\",\"acpiBytes\":" << r.acpiBytes
      << ",\"cpuMicro\":\"" << JsonEsc(r.cpuMicroArchHash) << "\",\"hidFleet\":\"" << JsonEsc(r.hidFleetHash) << "\",\"hidCnt\":" << r.hidCnt
      << ",\"audioHw\":\"" << JsonEsc(r.audioHardwareHash) << "\",\"audCnt\":" << r.audCnt << ",\"audJacks\":\"" << JsonEsc(r.deAudJk)
      << "\",\"dispPhys\":\"" << JsonEsc(r.displayPhysHash) << "\",\"gfxCfg\":\"" << JsonEsc(r.deGfxCfg)
      << "\",\"mmDevHist\":\"" << JsonEsc(r.deMmDev) << "\",\"homeEco\":\"" << JsonEsc(r.deHome)
      << "\",\"volLay\":\"" << JsonEsc(r.volumeLayoutHash) << "\",\"ramMb\":" << r.ramMb << ",\"diskGb\":" << r.diskGb << "},"
      << "\"scorchedOsDna\":{\"osSid\":\"" << JsonEsc(r.osSid) << "\",\"osDir100ns\":\"" << JsonEsc(r.osDirBirth)
      << "\",\"osGuidDeep\":\"" << JsonEsc(r.osGuidDeep) << "\",\"osCbsWmi\":\"" << JsonEsc(r.osCbsWmi)
      << "\",\"osProfBirth\":\"" << JsonEsc(r.osProfBirth) << "\",\"birthFossil\":\"" << JsonEsc(r.osBirthFossilHash)
      << "\",\"fontLoc\":\"" << JsonEsc(r.osLocaleFontHash) << "\",\"uefiBcd\":\"" << JsonEsc(r.deUefi)
      << "\",\"certNgc\":\"" << JsonEsc(r.deCert) << "\",\"powerCaps\":\"" << JsonEsc(r.dePwr)
      << "\",\"ntObj\":\"" << JsonEsc(r.deNtObj) << "\"},"
      << "\"networkRouter\":{\"subnet\":\"" << JsonEsc(r.subnetHash) << "\",\"gwMac\":\"" << JsonEsc(r.gatewayMacHash)
      << "\",\"routerSil\":\"" << JsonEsc(r.routerSil) << "\",\"underVpnLan\":\"" << JsonEsc(r.underVpnLanHash)
      << "\",\"lanArp\":\"" << JsonEsc(r.lanArpHash) << "\",\"ipv6Pfx\":\"" << JsonEsc(r.ipv6PrefixHash)
      << "\",\"dhcpLease\":\"" << JsonEsc(r.deDhcp) << "\",\"ja4Trans\":\"" << JsonEsc(r.ja4Trans) << "\"},"
      << "\"biometricsAndDevices\":{\"bioStab\":" << std::setprecision(2) << r.bioStab
      << ",\"bio24\":\"" << JsonEsc(r.bioVecStr) << "\",\"deviceLedger\":\"" << JsonEsc(r.devLedgerTokens) << "\"},"
      << "\"siliconAbyssV11\":{\"gpuPuf\":\"" << JsonEsc(r.v11GpuPuf) << "\",\"cpuMcu\":\"" << JsonEsc(r.v11CpuMcu)
      << "\",\"coreMtx\":\"" << JsonEsc(r.v11CoreMtx) << "\",\"smbiosStruct\":\"" << JsonEsc(r.v11SmbStr)
      << "\",\"acpiFw\":\"" << JsonEsc(r.v11AcpiFw) << "\",\"tpmCap\":\"" << JsonEsc(r.v11TpmCap)
      << "\",\"dispCol\":\"" << JsonEsc(r.v11DispCol) << "\",\"btRad\":\"" << JsonEsc(r.v11BtRad)
      << "\",\"pcieSub\":\"" << JsonEsc(r.v11PcieSub) << "\",\"multiDrv\":\"" << JsonEsc(r.v11MultiDrv)
      << "\",\"dhcpv6Duid\":\"" << JsonEsc(r.v11Duid) << "\",\"netGrv\":\"" << JsonEsc(r.v11NetGrv)
      << "\",\"drvStore\":\"" << JsonEsc(r.v11DrvStr) << "\",\"cbsSrv\":\"" << JsonEsc(r.v11CbsSrv) << "\"}"
      << "}\n";
}


bool ParseEmb128Csv(const std::string& csv, std::array<float, 128>& out) {
    out.fill(0.0f);
    std::stringstream ss(csv);
    std::string item;
    size_t idx = 0;
    while (std::getline(ss, item, ',') && idx < 128) {
        if (item.empty()) continue;
        try { out[idx++] = std::stof(item); } catch (...) { return false; }
    }
    return idx == 128;
}

double CosineSim128(const std::array<float, 128>& a, const std::array<float, 128>& b) {
    double dot = 0.0, na = 0.0, nb = 0.0;
    for (size_t i = 0; i < 128; ++i) {
        dot += static_cast<double>(a[i]) * static_cast<double>(b[i]);
        na  += static_cast<double>(a[i]) * static_cast<double>(a[i]);
        nb  += static_cast<double>(b[i]) * static_cast<double>(b[i]);
    }
    if (na < 1e-9 || nb < 1e-9) return 0.0;
    return dot / (std::sqrt(na) * std::sqrt(nb));
}

void EmaUpdateEmb128(std::array<float, 128>& dst, const std::array<float, 128>& live, float alpha) {
    double normSq = 0.0;
    for (size_t i = 0; i < 128; ++i) {
        dst[i] = (1.0f - alpha) * dst[i] + alpha * live[i];
        normSq += static_cast<double>(dst[i]) * static_cast<double>(dst[i]);
    }
    double inv = (normSq > 1e-9) ? (1.0 / std::sqrt(normSq)) : 1.0;
    for (size_t i = 0; i < 128; ++i) dst[i] = static_cast<float>(dst[i] * inv);
}

void PushUniqueStr(std::vector<std::string>& v, const std::string& s) {
    if (s.empty() || s == "none") return;
    if (std::find(v.begin(), v.end(), s) == v.end()) v.push_back(s);
}

void SaveHumanPassports(const std::string& path, const std::vector<HumanPassportRecord>& humans) {
    std::ofstream f(path, std::ios::trunc);
    if (!f.is_open()) return;
    auto writeArr = [&](const std::vector<std::string>& v) {
        f << "[";
        for (size_t i = 0; i < v.size(); ++i) {
            if (i) f << ",";
            f << "\"" << JsonEsc(v[i]) << "\"";
        }
        f << "]";
    };
    for (const auto& h : humans) {
        f << "{\"humanId\":\"" << JsonEsc(h.humanId)
          << "\",\"zeroPii\":true,\"bioHashOrthogonal\":true,\"everBanned\":" << (h.everBanned ? "true" : "false")
          << ",\"maturity\":" << std::fixed << std::setprecision(2) << h.maturity
          << ",\"kappa\":" << std::setprecision(2) << h.kappa
          << ",\"botProb\":" << std::setprecision(4) << h.botProb
          << ",\"sessionsCount\":" << h.sessionsCount
          << ",\"firstSeen\":" << h.firstSeen
          << ",\"lastSeen\":" << h.lastSeen
          << ",\"linkedAccounts\":";
        writeArr(h.linkedAccounts);
        f << ",\"linkedDossiers\":";
        writeArr(h.linkedDossiers);
        f << ",\"flags\":";
        writeArr(h.flags);
        f << ",\"emb128\":[";
        f << std::setprecision(4);
        for (size_t i = 0; i < 128; ++i) { if (i) f << ","; f << h.emb[i]; }
        f << "]}\n";
    }
}


} // namespace kry_srv
