#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <Windows.h>
#include <Psapi.h>
#include <TlHelp32.h>
#include <dxgi1_2.h>

#include "usermode_shield.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <iomanip>
#include <map>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

extern "C" {
    extern uint64_t g_ntdllStart;
    extern uint64_t g_ntdllEnd;
    extern uint64_t g_win32uStart;
    extern uint64_t g_win32uEnd;
    extern uint64_t g_icTotalSyscalls;
    extern uint64_t g_icRogueReturns;
    extern uint64_t g_icLastRogueRip;

    void KryInstrumentationCallback();
    uint32_t KryInvokeRawSyscall0(uint32_t ssn);
}

namespace kry {

namespace {

using NTSTATUS_KRY = LONG;
constexpr NTSTATUS_KRY KRY_STATUS_SUCCESS = 0;
constexpr NTSTATUS_KRY KRY_STATUS_INFO_LENGTH_MISMATCH = static_cast<NTSTATUS_KRY>(0xC0000004L);

using PFN_NtQuerySystemInformation = NTSTATUS_KRY(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
using PFN_NtSetInformationProcess  = NTSTATUS_KRY(NTAPI*)(HANDLE, ULONG, PVOID, ULONG);
using PFN_NtQueryInformationThread = NTSTATUS_KRY(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);

struct PROCESS_INSTRUMENTATION_CALLBACK_INFO_KRY {
    ULONG Version;
    ULONG Reserved;
    PVOID Callback;
};

struct SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX_KRY {
    PVOID     Object;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR HandleValue;
    ULONG     GrantedAccess;
    USHORT    CreatorBackTraceIndex;
    USHORT    ObjectTypeIndex;
    ULONG     HandleAttributes;
    ULONG     Reserved;
};

struct SYSTEM_HANDLE_INFORMATION_EX_KRY {
    ULONG_PTR NumberOfHandles;
    ULONG_PTR Reserved;
    SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX_KRY Handles[1];
};

struct DNS_CACHE_ENTRY_KRY {
    DNS_CACHE_ENTRY_KRY* pNext;
    PWSTR pszName;
    unsigned short wType;
    unsigned short wDataLength;
    unsigned long dwFlags;
};

using PFN_DnsGetCacheDataTable = BOOL(WINAPI*)(DNS_CACHE_ENTRY_KRY**);
using PFN_DnsFree = void(WINAPI*)(PVOID, int);

std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int len = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (len <= 0) return {};
    std::string out(len, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), out.data(), len, nullptr, nullptr);
    return out;
}

std::string ToLowerAscii(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

DWORD RvaToFileOffset(DWORD rva, const IMAGE_SECTION_HEADER* secs, WORD numSecs, size_t fileSize) {
    for (WORD i = 0; i < numSecs; ++i) {
        DWORD va = secs[i].VirtualAddress;
        DWORD span = (std::max)(secs[i].Misc.VirtualSize, secs[i].SizeOfRawData);
        if (rva >= va && rva < va + span) {
            DWORD off = rva - va + secs[i].PointerToRawData;
            return (off < fileSize) ? off : 0;
        }
    }
    return 0;
}

uint32_t AuditNtdllAgainstDisk(UserModeShieldInfo& out) {
    uint32_t ntYieldSsn = 0xFFFFFFFFu;
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (!hNtdll) return ntYieldSsn;

    wchar_t ntdllPath[MAX_PATH]{};
    if (!GetModuleFileNameW(hNtdll, ntdllPath, MAX_PATH)) return ntYieldSsn;

    HANDLE hFile = CreateFileW(ntdllPath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return ntYieldSsn;

    LARGE_INTEGER fsz{};
    if (!GetFileSizeEx(hFile, &fsz) || fsz.QuadPart < sizeof(IMAGE_DOS_HEADER)) {
        CloseHandle(hFile);
        return ntYieldSsn;
    }

    HANDLE hMap = CreateFileMappingW(hFile, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (!hMap) {
        CloseHandle(hFile);
        return ntYieldSsn;
    }

    const auto* diskBase = static_cast<const BYTE*>(MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 0));
    if (!diskBase) {
        CloseHandle(hMap);
        CloseHandle(hFile);
        return ntYieldSsn;
    }

    const size_t maxSz = static_cast<size_t>(fsz.QuadPart);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(diskBase);
    if (dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew > 0 &&
        static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) <= maxSz) {
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(diskBase + dos->e_lfanew);
        if (nt->Signature == IMAGE_NT_SIGNATURE) {
            DWORD expRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
            WORD numSecs = nt->FileHeader.NumberOfSections;
            const auto* secs = IMAGE_FIRST_SECTION(nt);
            DWORD expOff = RvaToFileOffset(expRva, secs, numSecs, maxSz);
            if (expOff != 0 && expOff + sizeof(IMAGE_EXPORT_DIRECTORY) <= maxSz) {
                const auto* expDir = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(diskBase + expOff);
                DWORD namesOff = RvaToFileOffset(expDir->AddressOfNames, secs, numSecs, maxSz);
                DWORD ordsOff  = RvaToFileOffset(expDir->AddressOfNameOrdinals, secs, numSecs, maxSz);
                DWORD funcsOff = RvaToFileOffset(expDir->AddressOfFunctions, secs, numSecs, maxSz);

                if (namesOff && ordsOff && funcsOff) {
                    const auto* names = reinterpret_cast<const DWORD*>(diskBase + namesOff);
                    const auto* ords  = reinterpret_cast<const WORD*>(diskBase + ordsOff);
                    const auto* funcs = reinterpret_cast<const DWORD*>(diskBase + funcsOff);

                    static const char* kCriticalApis[] = {
                        "NtReadVirtualMemory", "NtWriteVirtualMemory", "NtOpenProcess",
                        "NtQuerySystemInformation", "NtProtectVirtualMemory",
                        "NtAllocateVirtualMemory", "NtCreateThreadEx",
                        "NtDeviceIoControlFile", "NtSetInformationProcess",
                        "NtQueryInformationThread", "LdrLoadDll", "NtYieldExecution"
                    };

                    out.ntdllChecked = true;
                    const BYTE* memBase = reinterpret_cast<const BYTE*>(hNtdll);

                    for (DWORD i = 0; i < expDir->NumberOfNames; ++i) {
                        DWORD nOff = RvaToFileOffset(names[i], secs, numSecs, maxSz);
                        if (!nOff) continue;
                        const char* fn = reinterpret_cast<const char*>(diskBase + nOff);

                        bool target = false;
                        for (const char* k : kCriticalApis) {
                            if (std::strcmp(fn, k) == 0) {
                                target = true;
                                break;
                            }
                        }
                        if (!target) continue;

                        WORD ord = ords[i];
                        if (ord >= expDir->NumberOfFunctions) continue;
                        DWORD fnRva = funcs[ord];
                        DWORD fnDiskOff = RvaToFileOffset(fnRva, secs, numSecs, maxSz);
                        if (!fnDiskOff || fnDiskOff + 16 > maxSz) continue;

                        const BYTE* diskStub = diskBase + fnDiskOff;
                        const BYTE* memStub = memBase + fnRva;

                        if (std::strcmp(fn, "NtYieldExecution") == 0) {
                            // Standard Win11 x64 stub: 4C 8B D1 B8 <SSN:4>
                            if (diskStub[0] == 0x4C && diskStub[1] == 0x8B && diskStub[2] == 0xD1 && diskStub[3] == 0xB8) {
                                std::memcpy(&ntYieldSsn, diskStub + 4, sizeof(uint32_t));
                            }
                            continue;
                        }

                        out.ntdllStubsVerified++;
                        if (std::memcmp(diskStub, memStub, 16) != 0) {
                            out.ntdllClean = false;
                            out.ntdllHookedApis.push_back(fn);
                        }
                    }
                }
            }
        }
    }

    UnmapViewOfFile(diskBase);
    CloseHandle(hMap);
    CloseHandle(hFile);
    return ntYieldSsn;
}

void RunInstrumentationCallbackTest(UserModeShieldInfo& out, uint32_t ntYieldSsn, bool selfTestDirectSyscall) {
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    HMODULE hWin32u = GetModuleHandleW(L"win32u.dll");
    if (!hNtdll) return;

    MODULEINFO mi{};
    if (GetModuleInformation(GetCurrentProcess(), hNtdll, &mi, sizeof(mi))) {
        g_ntdllStart = reinterpret_cast<uint64_t>(mi.lpBaseOfDll);
        g_ntdllEnd   = g_ntdllStart + mi.SizeOfImage;
    }
    if (hWin32u && GetModuleInformation(GetCurrentProcess(), hWin32u, &mi, sizeof(mi))) {
        g_win32uStart = reinterpret_cast<uint64_t>(mi.lpBaseOfDll);
        g_win32uEnd   = g_win32uStart + mi.SizeOfImage;
    }

    g_icTotalSyscalls = 0;
    g_icRogueReturns = 0;
    g_icLastRogueRip = 0;

    auto pNtSetInfoProc = reinterpret_cast<PFN_NtSetInformationProcess>(
        GetProcAddress(hNtdll, "NtSetInformationProcess"));
    if (!pNtSetInfoProc) return;

    PROCESS_INSTRUMENTATION_CALLBACK_INFO_KRY ic{};
    ic.Version = 0;
    ic.Reserved = 0;
    ic.Callback = reinterpret_cast<PVOID>(&KryInstrumentationCallback);

    constexpr ULONG kProcessInstrumentationCallback = 0x28;
    NTSTATUS_KRY st = pNtSetInfoProc(GetCurrentProcess(), kProcessInstrumentationCallback, &ic, sizeof(ic));
    out.icStatus = st;
    if (st != KRY_STATUS_SUCCESS) {
        out.icSupported = false;
        return;
    }

    out.icSupported = true;

    // Trigger legitimate OS syscalls via ntdll to prove callback fires cleanly
    SYSTEM_INFO si{};
    GetNativeSystemInfo(&si);
    GetTickCount64();

    if (selfTestDirectSyscall && ntYieldSsn != 0xFFFFFFFFu) {
        // Intentional self-test: execute syscall directly from KRY_Agent.exe .text
        KryInvokeRawSyscall0(ntYieldSsn);
    }

    // Uninstall callback cleanly before reporting
    ic.Callback = nullptr;
    pNtSetInfoProc(GetCurrentProcess(), kProcessInstrumentationCallback, &ic, sizeof(ic));

    out.icSyscallTotal = g_icTotalSyscalls;
    out.icDirectSyscallCaught = g_icRogueReturns;
    out.icLastRogueRip = g_icLastRogueRip;
}

struct ModuleRange {
    uint64_t start;
    uint64_t end;
    std::string name;
};

std::vector<ModuleRange> GetLoadedModuleRanges() {
    std::vector<ModuleRange> ranges;
    HMODULE mods[512]{};
    DWORD needed = 0;
    if (!EnumProcessModules(GetCurrentProcess(), mods, sizeof(mods), &needed)) return ranges;
    size_t cnt = (std::min)(size_t(512), static_cast<size_t>(needed / sizeof(HMODULE)));
    for (size_t i = 0; i < cnt; ++i) {
        MODULEINFO mi{};
        if (GetModuleInformation(GetCurrentProcess(), mods[i], &mi, sizeof(mi))) {
            char nameBuf[MAX_PATH]{};
            GetModuleBaseNameA(GetCurrentProcess(), mods[i], nameBuf, MAX_PATH);
            uint64_t s = reinterpret_cast<uint64_t>(mi.lpBaseOfDll);
            ranges.push_back({ s, s + mi.SizeOfImage, nameBuf });
        }
    }
    return ranges;
}

bool IsAddrInRanges(uint64_t addr, const std::vector<ModuleRange>& ranges) {
    if (addr == 0) return true;
    for (const auto& r : ranges) {
        if (addr >= r.start && addr < r.end) return true;
    }
    return false;
}

void AuditMemoryAndThreads(UserModeShieldInfo& out) {
    auto ranges = GetLoadedModuleRanges();

    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    const BYTE* addr = reinterpret_cast<const BYTE*>(si.lpMinimumApplicationAddress);
    const BYTE* maxAddr = reinterpret_cast<const BYTE*>(si.lpMaximumApplicationAddress);

    MEMORY_BASIC_INFORMATION mbi{};
    while (addr < maxAddr && VirtualQuery(addr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE) {
            bool isExec = (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ |
                                          PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
            if (isExec) {
                out.privateExecRegions++;
            }
        }
        addr += mbi.RegionSize;
        if (mbi.RegionSize == 0) break;
    }

    // Current thread stack check via RtlCaptureStackBackTrace
    void* stackFrames[16]{};
    USHORT captured = RtlCaptureStackBackTrace(0, 16, stackFrames, nullptr);
    for (USHORT i = 0; i < captured; ++i) {
        if (!IsAddrInRanges(reinterpret_cast<uint64_t>(stackFrames[i]), ranges)) {
            out.suspiciousThreads++;
            out.threadNotes.push_back("Current thread stack frame in unbacked memory");
            break;
        }
    }

    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    auto pNtQueryThread = hNtdll
        ? reinterpret_cast<PFN_NtQueryInformationThread>(GetProcAddress(hNtdll, "NtQueryInformationThread"))
        : nullptr;

    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (hSnap == INVALID_HANDLE_VALUE) return;

    const DWORD selfPid = GetCurrentProcessId();
    const DWORD selfTid = GetCurrentThreadId();

    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    if (Thread32First(hSnap, &te)) {
        do {
            if (te.th32OwnerProcessID != selfPid) continue;
            out.threadCount++;

            HANDLE hThread = OpenThread(THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION,
                                        FALSE, te.th32ThreadID);
            if (!hThread) continue;

            if (pNtQueryThread) {
                PVOID startAddr = nullptr;
                constexpr ULONG kThreadQuerySetWin32StartAddress = 9;
                if (pNtQueryThread(hThread, kThreadQuerySetWin32StartAddress, &startAddr, sizeof(startAddr), nullptr) == KRY_STATUS_SUCCESS) {
                    if (!IsAddrInRanges(reinterpret_cast<uint64_t>(startAddr), ranges)) {
                        out.suspiciousThreads++;
                        out.threadNotes.push_back("TID=" + std::to_string(te.th32ThreadID) + " startAddr outside loaded modules");
                    }
                }
            }

            if (te.th32ThreadID != selfTid) {
                if (SuspendThread(hThread) != static_cast<DWORD>(-1)) {
                    CONTEXT ctx{};
                    ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_DEBUG_REGISTERS;
                    BOOL gotCtx = GetThreadContext(hThread, &ctx);
                    ResumeThread(hThread);

                    if (gotCtx) {
                        if (ctx.Dr0 != 0 || ctx.Dr1 != 0 || ctx.Dr2 != 0 || ctx.Dr3 != 0 || (ctx.Dr7 & 0xFF) != 0) {
                            out.hwbpThreads++;
                            out.threadNotes.push_back("TID=" + std::to_string(te.th32ThreadID) + " hardware breakpoint DR0-DR3 set");
                        }
                        if (!IsAddrInRanges(ctx.Rip, ranges)) {
                            out.suspiciousThreads++;
                            out.threadNotes.push_back("TID=" + std::to_string(te.th32ThreadID) + " RIP outside loaded modules");
                        }
                    }
                }
            }
            CloseHandle(hThread);
        } while (Thread32Next(hSnap, &te));
    }
    CloseHandle(hSnap);
}

void AuditSystemHandles(UserModeShieldInfo& out) {
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (!hNtdll) return;
    auto pNtQuerySys = reinterpret_cast<PFN_NtQuerySystemInformation>(
        GetProcAddress(hNtdll, "NtQuerySystemInformation"));
    if (!pNtQuerySys) return;

    HANDLE hSelfDup = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(),
                         &hSelfDup, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
        return;
    }

    ULONG bufSize = 1024 * 1024;
    std::vector<BYTE> buf(bufSize);
    constexpr ULONG kSystemExtendedHandleInformation = 64;
    NTSTATUS_KRY st = KRY_STATUS_INFO_LENGTH_MISMATCH;

    for (int attempt = 0; attempt < 8; ++attempt) {
        ULONG needed = 0;
        st = pNtQuerySys(kSystemExtendedHandleInformation, buf.data(), bufSize, &needed);
        if (st == KRY_STATUS_SUCCESS) break;
        if (st != KRY_STATUS_INFO_LENGTH_MISMATCH) break;
        bufSize = (std::max)(bufSize * 2, needed + 64 * 1024);
        if (bufSize > 64 * 1024 * 1024) break;
        buf.resize(bufSize);
    }

    if (st != KRY_STATUS_SUCCESS) {
        CloseHandle(hSelfDup);
        return;
    }

    const auto* info = reinterpret_cast<const SYSTEM_HANDLE_INFORMATION_EX_KRY*>(buf.data());
    const ULONG_PTR selfPid = GetCurrentProcessId();
    const ULONG_PTR dupVal = reinterpret_cast<ULONG_PTR>(hSelfDup);
    PVOID selfEprocessObj = nullptr;

    for (ULONG_PTR i = 0; i < info->NumberOfHandles; ++i) {
        if (info->Handles[i].UniqueProcessId == selfPid && info->Handles[i].HandleValue == dupVal) {
            selfEprocessObj = info->Handles[i].Object;
            break;
        }
    }
    CloseHandle(hSelfDup);
    if (!selfEprocessObj) return;

    // Build PID -> Process Name lookup
    std::unordered_map<ULONG_PTR, std::string> pidNames;
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(hSnap, &pe)) {
            do {
                pidNames[pe.th32ProcessID] = WideToUtf8(pe.szExeFile);
            } while (Process32NextW(hSnap, &pe));
        }
        CloseHandle(hSnap);
    }

    auto isSystemHost = [](const std::string& n) {
        std::string l = ToLowerAscii(n);
        return l == "system" || l == "csrss.exe" || l == "lsass.exe" || l == "services.exe" ||
               l == "svchost.exe" || l == "smss.exe" || l == "audiodg.exe" || l == "conhost.exe" ||
               l == "msmpeng.exe" || l == "defender";
    };

    for (ULONG_PTR i = 0; i < info->NumberOfHandles; ++i) {
        const auto& h = info->Handles[i];
        if (h.Object != selfEprocessObj || h.UniqueProcessId == selfPid) continue;

        out.foreignHandleCount++;
        std::string procName = pidNames.count(h.UniqueProcessId) ? pidNames[h.UniqueProcessId] : ("PID_" + std::to_string(h.UniqueProcessId));
        bool highPrivMask = (h.GrantedAccess & (PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD)) != 0;

        if (highPrivMask && !isSystemHost(procName)) {
            out.suspiciousHandleCount++;
            std::ostringstream oss;
            oss << procName << " (PID=" << h.UniqueProcessId << ", Access=0x"
                << std::hex << h.GrantedAccess << ")";
            out.foreignHolders.push_back(oss.str());
        }
    }
}

void AuditDisplayEdid(UserModeShieldInfo& out) {
    // Enumerate attached DXGI outputs
    IDXGIFactory1* pFactory = nullptr;
    if (SUCCEEDED(CreateDXGIFactory1(__uuidof(IDXGIFactory1), reinterpret_cast<void**>(&pFactory))) && pFactory) {
        IDXGIAdapter1* pAdapter = nullptr;
        for (UINT a = 0; pFactory->EnumAdapters1(a, &pAdapter) != DXGI_ERROR_NOT_FOUND; ++a) {
            IDXGIOutput* pOutput = nullptr;
            for (UINT o = 0; pAdapter->EnumOutputs(o, &pOutput) != DXGI_ERROR_NOT_FOUND; ++o) {
                DXGI_OUTPUT_DESC od{};
                if (SUCCEEDED(pOutput->GetDesc(&od))) {
                    out.monitorCount++;
                }
                pOutput->Release();
            }
            pAdapter->Release();
        }
        pFactory->Release();
    }

    // Read EDID descriptors from HKLM\SYSTEM\CurrentControlSet\Enum\DISPLAY
    HKEY hDisplay = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Enum\\DISPLAY", 0, KEY_READ, &hDisplay) == ERROR_SUCCESS) {
        wchar_t mfgKeyName[256]{};
        for (DWORD i = 0;; ++i) {
            DWORD mfgLen = 256;
            if (RegEnumKeyExW(hDisplay, i, mfgKeyName, &mfgLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;

            HKEY hMfg = nullptr;
            if (RegOpenKeyExW(hDisplay, mfgKeyName, 0, KEY_READ, &hMfg) != ERROR_SUCCESS) continue;

            wchar_t instName[256]{};
            for (DWORD j = 0;; ++j) {
                DWORD instLen = 256;
                if (RegEnumKeyExW(hMfg, j, instName, &instLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;

                HKEY hDevParams = nullptr;
                std::wstring sub = std::wstring(instName) + L"\\Device Parameters";
                if (RegOpenKeyExW(hMfg, sub.c_str(), 0, KEY_READ, &hDevParams) == ERROR_SUCCESS) {
                    BYTE edid[256]{};
                    DWORD edidLen = sizeof(edid);
                    DWORD type = 0;
                    if (RegQueryValueExW(hDevParams, L"EDID", nullptr, &type, edid, &edidLen) == ERROR_SUCCESS && edidLen >= 128) {
                        std::string monName = WideToUtf8(mfgKeyName);
                        // Parse 4 x 18-byte detailed timing/monitor descriptor blocks (bytes 54..125)
                        for (int b = 54; b <= 108; b += 18) {
                            if (edid[b] == 0 && edid[b + 1] == 0 && edid[b + 2] == 0 && edid[b + 3] == 0xFC) {
                                std::string parsed;
                                for (int k = 5; k < 18; ++k) {
                                    char ch = static_cast<char>(edid[b + k]);
                                    if (ch == '\n' || ch == '\r' || ch == '\0') break;
                                    if (ch >= 0x20 && ch <= 0x7E) parsed.push_back(ch);
                                }
                                if (!parsed.empty()) monName += " (" + parsed + ")";
                            }
                        }
                        out.monitors.push_back(monName);
                        std::string lower = ToLowerAscii(monName);
                        if (lower.find("elgato") != std::string::npos ||
                            lower.find("avermedia") != std::string::npos ||
                            lower.find("magewell") != std::string::npos ||
                            lower.find("capture") != std::string::npos ||
                            lower.find("cam link") != std::string::npos ||
                            lower.find("virtual") != std::string::npos) {
                            out.captureCardDetected = true;
                        }
                    }
                    RegCloseKey(hDevParams);
                }
            }
            RegCloseKey(hMfg);
        }
        RegCloseKey(hDisplay);
    }
}

void AuditDnsAndArp(UserModeShieldInfo& out) {
    // 1. Windows DNS Resolver Cache (DnsGetCacheDataTable)
    HMODULE hDns = LoadLibraryW(L"dnsapi.dll");
    if (hDns) {
        auto pGetDns = reinterpret_cast<PFN_DnsGetCacheDataTable>(GetProcAddress(hDns, "DnsGetCacheDataTable"));
        auto pDnsFree = reinterpret_cast<PFN_DnsFree>(GetProcAddress(hDns, "DnsFree"));
        DNS_CACHE_ENTRY_KRY* head = nullptr;
        if (pGetDns && pGetDns(&head) && head) {
            static const char* kSuspectDomains[] = {
                "unknowncheats", "kdmapper", "spoofer", "aimware", "neverlose",
                "elocarry", "kernaim", "clutch-solution", "ring-1", "engineowning"
            };
            DNS_CACHE_ENTRY_KRY* cur = head;
            while (cur) {
                DNS_CACHE_ENTRY_KRY* next = cur->pNext;
                out.dnsCacheCount++;
                if (cur->pszName) {
                    std::string dom = WideToUtf8(cur->pszName);
                    std::string low = ToLowerAscii(dom);
                    for (const char* kw : kSuspectDomains) {
                        if (low.find(kw) != std::string::npos) {
                            out.dnsFlaggedDomains.push_back(dom);
                            break;
                        }
                    }
                    if (pDnsFree) pDnsFree(cur->pszName, 0);
                }
                if (pDnsFree) pDnsFree(cur, 0);
                cur = next;
            }
        }
        FreeLibrary(hDns);
    }

    // 2. ARP / IPv4 Neighbor Cache (GetIpNetTable2)
    PMIB_IPNET_TABLE2 pNetTable = nullptr;
    if (GetIpNetTable2(AF_INET, &pNetTable) == NO_ERROR && pNetTable) {
        std::map<std::string, int> macToUnicastIps;
        for (ULONG i = 0; i < pNetTable->NumEntries; ++i) {
            const auto& row = pNetTable->Table[i];
            if (row.State < NlnsReachable || row.PhysicalAddressLength != 6) continue;
            // Ignore broadcast / multicast MACs
            if ((row.PhysicalAddress[0] & 0x01) != 0) continue;
            bool allFF = true;
            for (int k = 0; k < 6; ++k) if (row.PhysicalAddress[k] != 0xFF) allFF = false;
            if (allFF) continue;

            out.arpNeighborCount++;
            std::ostringstream oss;
            oss << std::uppercase << std::hex << std::setfill('0');
            for (int k = 0; k < 6; ++k) {
                if (k) oss << ":";
                oss << std::setw(2) << static_cast<unsigned int>(row.PhysicalAddress[k]);
            }
            macToUnicastIps[oss.str()]++;
        }
        for (const auto& kv : macToUnicastIps) {
            if (kv.second >= 4) {
                out.arpSpoofSuspected = true;
                out.arpNotes.push_back("Single MAC (" + kv.first + ") bound to " + std::to_string(kv.second) + " neighbor IPs (proxy/MITM)");
            }
        }
        FreeMibTable(pNetTable);
    }
}

} // namespace

UserModeShieldInfo CollectUserModeShield(bool selfTestDirectSyscall) {
    UserModeShieldInfo out;
    uint32_t ntYieldSsn = AuditNtdllAgainstDisk(out);
    RunInstrumentationCallbackTest(out, ntYieldSsn, selfTestDirectSyscall);
    AuditMemoryAndThreads(out);
    AuditSystemHandles(out);
    AuditDisplayEdid(out);
    AuditDnsAndArp(out);
    return out;
}

} // namespace kry
