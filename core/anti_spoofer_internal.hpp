#pragma once
#include <Windows.h>
#include <cstdint>
#include <string>
#include <vector>

#include "anti_spoofer.hpp"

namespace kry::as_detail {

struct WmiHardwareInfo {
    std::string sysUuid;
    std::string boardSerial;
    struct WmiDisk {
        std::string deviceId;
        std::string model;
        std::string serial;
    };
    struct MsftDisk {
        std::string deviceId;
        std::string uniqueId;
        std::string serial;
    };
    struct MsftReliability {
        std::string deviceId;
        uint64_t powerOnHours = 0;
        uint64_t wear = 0;
        bool valid = false;
    };
    std::vector<WmiDisk> disks;
    std::vector<MsftDisk> msftDisks;
    std::vector<MsftReliability> reliability;
};

std::string WideToUtf8(const std::wstring& w);
std::string TrimCopy(std::string s);
std::string ToLowerAscii(std::string s);
std::string CanonicalSerial(std::string s);
uint64_t    FileTimeToUnixEpoch(const FILETIME& ft);
std::string ReadRegString(HKEY root, const wchar_t* subkey, const wchar_t* valueName, uint64_t* outWriteEpoch = nullptr);
uint32_t    ReadRegDword(HKEY root, const wchar_t* subkey, const wchar_t* valueName);
std::string Sha256Hex(const BYTE* data, size_t size);
std::string BytesToHex(const BYTE* data, size_t size);
std::string FormatMacBytes(const BYTE* b, size_t n);
bool        LooksSyntheticSerial(const std::string& raw);
bool        IsLowEntropySyntheticGuid(const std::string& rawUuid);

void            QueryTcgPcr1BootAnchor(AntiSpooferReport& out);
WmiHardwareInfo QueryWmiHardware();
void            QuerySmbiosDeepAndAcpiAndCpuid(AntiSpooferReport& out, const std::vector<DeviceNode>& devices);
void            QueryStorageChannels(AntiSpooferReport& out, const WmiHardwareInfo& wmi);
void            QueryNicAndGatewayAndWifi(AntiSpooferReport& out);

} // namespace kry::as_detail
