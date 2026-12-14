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

#include "live_session.hpp"
#include "kry_vm.hpp"

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace kry::ls_detail {

constexpr const wchar_t* kGamePipeName = L"\\\\.\\pipe\\kry_ipc";

std::map<std::string, std::string> ParseKvLine(const std::string& line);
std::string SanitizeTok(std::string s);
std::string CanonAlnumUpper(const std::string& s);
bool TcpSendLine(SOCKET s, const std::string& msg);
bool TcpRecvLine(SOCKET s, std::string& out);
bool QueryGamePipe(const std::string& req, std::string& outResp);

struct LiveTelemetryState {
    std::string telPayload;
    std::string tracerDir;
    std::string localSpoofWhy;
    std::string effCloudEvid;
    int         effCloudConf = 0;
    std::string effVmEvid;
    int         effVmConf = 0;
    std::string effDramHash;
    std::string effNvmeCurve;
    std::string curHashChain;
    uint32_t    seq = 1;
    uint32_t    effResetCnt = 0;
    int         effLegacyDrv = 0;
    double      effGpuPpm = 0.0;
    double      effAudPpm = 0.0;
    double      effVbPpm = 0.0;
    double      effSmtNs = 0.0;
    double      effCcdNs = 0.0;
    bool        midMatchSpoofActive = false;
    bool        reidMidLeak = false;
    bool        v5ModStomp = false;
    bool        v5SleepObf = false;
    bool        v5HashTamper = false;
    bool        v5PhysReplay = false;
    bool        v5SprtSlowDrip = false;
    VmExecContext vctx{};
};

void BuildInitialTelemetryPayload(
    const LiveSessionConfig& cfg,
    const AttestationStatus& att,
    const AntiSpooferReport& antiSpoof,
    uint64_t nonce,
    const std::string& nonceHex,
    const std::string& privacySalt,
    uint64_t physSeed,
    uint64_t reflexSeed,
    const std::vector<uint8_t>& vmBytes,
    bool gamePaired,
    uint32_t gamePid,
    const std::string& gameTok,
    LiveTelemetryState& st);

} // namespace kry::ls_detail
