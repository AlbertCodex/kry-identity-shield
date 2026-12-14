#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <Windows.h>
#include <Psapi.h>
#include <intrin.h>

#include "quantum_bus_net_v75.hpp"
#include "kry_crypto.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

namespace kry {

namespace {

std::string RegReadTcpParam(const char* name) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
                      "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters",
                      0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS) {
        return "def";
    }
    DWORD val = 0;
    DWORD cb = sizeof(val);
    DWORD type = 0;
    std::string out = "def";
    if (RegQueryValueExA(hKey, name, nullptr, &type, reinterpret_cast<LPBYTE>(&val), &cb) == ERROR_SUCCESS &&
        type == REG_DWORD) {
        out = std::to_string(val);
    }
    RegCloseKey(hKey);
    return out;
}

// =========================================================================
// 1. Active DMA Cache-Coherency Snoop Probe + Untouched Page Tripwire
// =========================================================================
void RunActiveDmaBusAndTripwireProbe(AntiSpooferReport& rep) {
    // A) Arm 4 untouched private MEM_COMMIT decoy pages (NEVER read/written by our process!)
    //    If an external kernel MmCopyVirtualMemory / RPM scanner dumps our private pages,
    //    Windows faults them in and flips VirtualAttributes.Valid from 0 -> 1!
    constexpr size_t kDecoyPages = 4;
    constexpr size_t kPageSize = 4096;
    auto* decoy = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, kDecoyPages * kPageSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    rep.memTripwirePagesArmed = decoy ? static_cast<int>(kDecoyPages) : 0;

    // B) 3-Burst CLFLUSH + MFENCE + RDTSCP Cache-Coherency Tail-Latency Probe
    //    Taking the MINIMUM across 3 short bursts eliminates single-interrupt OS scheduler noise (Zero-FP!).
    auto* buf = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (buf) {
        for (size_t i = 0; i < 65536; i += 64) buf[i] = static_cast<uint8_t>((i >> 6) ^ 0xA5u);

        DWORD_PTR prevAff = SetThreadAffinityMask(GetCurrentThread(), 1ULL);
        unsigned int aux = 0;

        double bestP50 = 1e9;
        double bestP95 = 1e9;
        double bestRatio = 1e9;

        for (int burst = 0; burst < 3; ++burst) {
            std::vector<double> samples;
            samples.reserve(256);

            // Warm-up
            for (int w = 0; w < 16; ++w) {
                volatile uint8_t v = buf[(w * 256) & 65535];
                (void)v;
            }

            for (int i = 0; i < 256; ++i) {
                volatile uint8_t* ptr = buf + ((i * 256) & 65535);
                _mm_clflush(const_cast<uint8_t*>(ptr));
                _mm_mfence();
                _mm_lfence();
                uint64_t t0 = __rdtscp(&aux);
                volatile uint8_t val = *ptr;
                _mm_lfence();
                uint64_t t1 = __rdtscp(&aux);
                (void)val;
                if (t1 > t0) samples.push_back(static_cast<double>(t1 - t0));
            }

            if (samples.size() >= 64) {
                std::sort(samples.begin(), samples.end());
                double p50 = samples[samples.size() / 2];
                double p95 = samples[(samples.size() * 95) / 100];
                double ratio = (p50 > 1.0) ? (p95 / p50) : 1.0;
                if (ratio < bestRatio) {
                    bestRatio = ratio;
                    bestP50 = p50;
                    bestP95 = p95;
                }
            }
        }

        if (prevAff) SetThreadAffinityMask(GetCurrentThread(), prevAff);
        VirtualFree(buf, 0, MEM_RELEASE);

        if (bestP50 < 1e8) {
            rep.clflushP50Cycles = bestP50;
            rep.clflushP99Cycles = bestP95;
            rep.dmaBusJitterRatio = bestRatio;
            // Sustained high coherent tail across ALL 3 bursts (immune to single OS tick)
            rep.dmaBusSnoopSuspected = (bestRatio > 4.5 && bestP95 > 1200.0);

            // Quantized bus silicon fingerprint (25-cycle buckets for thermal stability)
            int qP50 = static_cast<int>(bestP50 / 25.0);
            int qRat = static_cast<int>(bestRatio * 2.0);
            std::ostringstream oss;
            oss << "KRY_BUS_V75|" << qP50 << "|" << qRat << "|" << rep.dramSiliconHash;
            rep.busPhysicsHash = Sha256HexStr(oss.str()).substr(0, 16);
        }
    }

    // Check untouched decoy pages via QueryWorkingSetEx
    int tripped = 0;
    if (decoy) {
        PSAPI_WORKING_SET_EX_INFORMATION ws[kDecoyPages]{};
        for (size_t i = 0; i < kDecoyPages; ++i) {
            ws[i].VirtualAddress = decoy + i * kPageSize;
        }
        if (QueryWorkingSetEx(GetCurrentProcess(), ws, sizeof(ws))) {
            for (size_t i = 0; i < kDecoyPages; ++i) {
                if (ws[i].VirtualAttributes.Valid) {
                    tripped++;
                }
            }
        }
        VirtualFree(decoy, 0, MEM_RELEASE);
    }
    rep.memTripwirePagesTripped = tripped;
}

// =========================================================================
// 2. Network Physics: Router Silicon (ICMP RTT+TTL), Tunnel MTU, JA4 Transport
// =========================================================================
void RunNetworkPhysicsAndRouterAudit(AntiSpooferReport& rep) {
    WSADATA wsa{};
    bool wsaOk = (WSAStartup(MAKEWORD(2, 2), &wsa) == 0);

    // A) Inspect Adapters for Primary Physical MTU, Tunnel MTU Clamping, Gateway IP & LAN DNS
    ULONG bufLen = 32768;
    std::vector<uint8_t> adaptBuf(bufLen);
    auto* addrs = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(adaptBuf.data());
    DWORD flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_INCLUDE_PREFIX;
    ULONG rc = GetAdaptersAddresses(AF_INET, flags, nullptr, addrs, &bufLen);
    if (rc == ERROR_BUFFER_OVERFLOW) {
        adaptBuf.resize(bufLen);
        addrs = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(adaptBuf.data());
        rc = GetAdaptersAddresses(AF_INET, flags, nullptr, addrs, &bufLen);
    }

    uint32_t primaryMtu = 1500;
    uint32_t lowestTunnelMtu = 1500;
    bool tunnelMtuClamped = false;
    std::string physGwIp;
    std::string lanDnsProfile;
    std::string gwSubnetPrefix;

    if (rc == NO_ERROR) {
        for (auto* a = addrs; a != nullptr; a = a->Next) {
            if (a->OperStatus != IfOperStatusUp) continue;
            if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;

            std::string desc;
            if (a->Description) {
                for (wchar_t* p = a->Description; *p; ++p) desc.push_back(static_cast<char>(std::tolower(*p & 0xFF)));
            }
            bool isTunnel = (a->IfType == IF_TYPE_TUNNEL || a->IfType == IF_TYPE_PPP ||
                             desc.find("wireguard") != std::string::npos ||
                             desc.find("wintun") != std::string::npos ||
                             desc.find("openvpn") != std::string::npos ||
                             desc.find("tap-windows") != std::string::npos ||
                             desc.find("tailscale") != std::string::npos ||
                             desc.find("nordlynx") != std::string::npos ||
                             desc.find("cloudflare") != std::string::npos);
            bool isVirtSwitch = (desc.find("vethernet") != std::string::npos ||
                                 desc.find("wsl") != std::string::npos ||
                                 desc.find("vmware") != std::string::npos ||
                                 desc.find("virtualbox") != std::string::npos);

            if (isTunnel && a->Mtu > 0) {
                if (a->Mtu < lowestTunnelMtu) lowestTunnelMtu = a->Mtu;
                if (a->Mtu < 1460) tunnelMtuClamped = true;
            } else if (!isVirtSwitch && a->FirstGatewayAddress && a->Mtu > 0) {
                primaryMtu = a->Mtu;
                auto* sin = reinterpret_cast<sockaddr_in*>(a->FirstGatewayAddress->Address.lpSockaddr);
                if (sin && sin->sin_family == AF_INET) {
                    char ipBuf[64]{};
                    if (inet_ntop(AF_INET, &sin->sin_addr, ipBuf, sizeof(ipBuf))) {
                        physGwIp = ipBuf;
                        // Extract /24 subnet prefix of local router (e.g. 192.168.1)
                        std::string g(ipBuf);
                        auto dot = g.rfind('.');
                        if (dot != std::string::npos) gwSubnetPrefix = g.substr(0, dot);
                    }
                }
                // Classify DNS topology (LAN router DNS vs Public 1.1.1.1/8.8.8.8 vs ISP)
                if (a->FirstDnsServerAddress) {
                    auto* dsin = reinterpret_cast<sockaddr_in*>(a->FirstDnsServerAddress->Address.lpSockaddr);
                    if (dsin && dsin->sin_family == AF_INET) {
                        char dBuf[64]{};
                        if (inet_ntop(AF_INET, &dsin->sin_addr, dBuf, sizeof(dBuf))) {
                            std::string ds(dBuf);
                            if (ds == physGwIp) lanDnsProfile = "ROUTER_DNS";
                            else if (ds == "1.1.1.1" || ds == "1.0.0.1") lanDnsProfile = "CF_DNS";
                            else if (ds == "8.8.8.8" || ds == "8.8.4.4") lanDnsProfile = "GOOGLE_DNS";
                            else lanDnsProfile = "ISP_OR_CUSTOM_DNS";
                        }
                    }
                }
            }
        }
    }

    // B) Check Windows IPv4 Routing Table for Split-Route VPN Hijack (0.0.0.0/1 + 128.0.0.0/1)
    bool hasZeroHalf = false;
    bool hasTopHalf = false;
    ULONG fwdSz = 0;
    if (GetIpForwardTable(nullptr, &fwdSz, FALSE) == ERROR_INSUFFICIENT_BUFFER && fwdSz > 0) {
        std::vector<uint8_t> fwdBuf(fwdSz);
        auto* tbl = reinterpret_cast<MIB_IPFORWARDTABLE*>(fwdBuf.data());
        if (GetIpForwardTable(tbl, &fwdSz, FALSE) == NO_ERROR) {
            for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                uint32_t dst = ntohl(tbl->table[i].dwForwardDest);
                uint32_t msk = ntohl(tbl->table[i].dwForwardMask);
                if (dst == 0x00000000u && msk == 0x80000000u) hasZeroHalf = true; // 0.0.0.0/1
                if (dst == 0x80000000u && msk == 0x80000000u) hasTopHalf = true;  // 128.0.0.0/1
            }
        }
    }
    bool splitRouteVpn = (hasZeroHalf && hasTopHalf) || tunnelMtuClamped;

    // C) Physical Router Silicon Probe via IcmpSendEcho (Gateway RTT floor + Router OS TTL!)
    //    Distinguishes Linux/OpenWrt/Keenetic/Asus/MikroTik (TTL=64), Windows ICS (128), Cisco/ISP (255)
    uint32_t bestRtt = 0;
    uint32_t routerTtl = 0;
    std::string targetGw = !physGwIp.empty() ? physGwIp : rep.gatewayIp;
    if (!targetGw.empty()) {
        IN_ADDR gwAddr{};
        if (inet_pton(AF_INET, targetGw.c_str(), &gwAddr) == 1) {
            HANDLE hIcmp = IcmpCreateFile();
            if (hIcmp != INVALID_HANDLE_VALUE) {
                char sendData[16] = "KRY_ROUTER_V75";
                uint8_t replyBuf[sizeof(ICMP_ECHO_REPLY) + 64]{};
                uint32_t minRtt = 999999;
                for (int p = 0; p < 4; ++p) {
                    DWORD cnt = IcmpSendEcho(hIcmp, gwAddr.S_un.S_addr, sendData, sizeof(sendData),
                                             nullptr, replyBuf, sizeof(replyBuf), 150);
                    if (cnt > 0) {
                        const auto* er = reinterpret_cast<const ICMP_ECHO_REPLY*>(replyBuf);
                        if (er->Status == IP_SUCCESS) {
                            if (er->RoundTripTime < minRtt) minRtt = er->RoundTripTime;
                            if (routerTtl == 0) routerTtl = er->Options.Ttl;
                        }
                    }
                }
                if (minRtt < 999999) bestRtt = minRtt;
                IcmpCloseHandle(hIcmp);
            }
        }
    }

    // D) JA4-Style Windows TCP/IP Transport Stack Fingerprint (Registry + Winsock defaults)
    int sockRcvBuf = 0, sockSndBuf = 0, sockOptLen = sizeof(int);
    if (wsaOk) {
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s != INVALID_SOCKET) {
            getsockopt(s, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<char*>(&sockRcvBuf), &sockOptLen);
            sockOptLen = sizeof(int);
            getsockopt(s, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<char*>(&sockSndBuf), &sockOptLen);
            closesocket(s);
        }
    }
    std::ostringstream ja4Raw;
    ja4Raw << "JA4T_V75|ttl=" << RegReadTcpParam("DefaultTTL")
           << "|win=" << RegReadTcpParam("TcpWindowSize")
           << "|pmtu=" << RegReadTcpParam("EnablePMTUDiscovery")
           << "|1323=" << RegReadTcpParam("Tcp1323Opts")
           << "|mtu=" << primaryMtu
           << "|rcv=" << sockRcvBuf
           << "|snd=" << sockSndBuf;
    rep.ja4TransportHash = Sha256HexStr(ja4Raw.str()).substr(0, 16);

    // E) Under-VPN Physical Router Silicon Silhouette Hash (survives active VPN + OS reinstall!)
    std::ostringstream rtrRaw;
    rtrRaw << "KRY_ROUTER_SIL_V75|gwMac=" << (rep.gatewayMac.empty() ? "none" : rep.gatewayMac)
           << "|gwSub=" << (gwSubnetPrefix.empty() ? "none" : gwSubnetPrefix)
           << "|ttl=" << routerTtl
           << "|mtu=" << primaryMtu
           << "|dns=" << (lanDnsProfile.empty() ? "none" : lanDnsProfile);
    rep.routerSiliconHash = Sha256HexStr(rtrRaw.str()).substr(0, 20);

    rep.routerIcmpRttMs = bestRtt;
    rep.routerIcmpTtl = routerTtl;
    rep.primaryInterfaceMtu = primaryMtu;
    rep.lowestActiveTunnelMtu = lowestTunnelMtu;
    rep.vpnSplitRouteDetected = splitRouteVpn;

    std::ostringstream sum;
    sum << (splitRouteVpn ? "VPN_TUNNEL_MTU_" + std::to_string(lowestTunnelMtu) : "NATIVE_LAN_MTU_" + std::to_string(primaryMtu))
        << "_GW_TTL" << routerTtl << "_RTT" << bestRtt << "ms";
    rep.netPhysicsSummary = sum.str();

    if (wsaOk) WSACleanup();
}

} // namespace

void CollectQuantumBusAndNetPhysicsV75(AntiSpooferReport& rep) {
    RunActiveDmaBusAndTripwireProbe(rep);
    RunNetworkPhysicsAndRouterAudit(rep);
}

} // namespace kry
