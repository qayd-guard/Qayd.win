#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <tlhelp32.h>
#include <winternl.h>

#include "../common/acl_guard.hpp"
#include "../common/config_model.hpp"

#include <algorithm>
#include <string>
#include <vector>

namespace qayd::tamper {

using NtQueryInformationProcessFn = NTSTATUS(NTAPI*)(
    HANDLE ProcessHandle,
    ULONG ProcessInformationClass,
    PVOID ProcessInformation,
    ULONG ProcessInformationLength,
    PULONG ReturnLength);

inline std::wstring GetProcessCommandLine(DWORD pid) {
    static auto pNtQuery = reinterpret_cast<NtQueryInformationProcessFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"));
    if (!pNtQuery) return L"";

    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hProc) return L"";

    ULONG needed = 0;
    constexpr ULONG ProcessCommandLineInformation = 60;
    std::vector<uint8_t> buf(4096);
    NTSTATUS st = pNtQuery(hProc, ProcessCommandLineInformation, buf.data(),
                           static_cast<ULONG>(buf.size()), &needed);
    if (st == static_cast<NTSTATUS>(0xC0000004L) && needed > buf.size() && needed < 65536) {
        buf.resize(needed);
        st = pNtQuery(hProc, ProcessCommandLineInformation, buf.data(),
                      static_cast<ULONG>(buf.size()), &needed);
    }
    CloseHandle(hProc);
    if (st != 0) return L"";

    auto* ustr = reinterpret_cast<UNICODE_STRING*>(buf.data());
    if (!ustr->Buffer || ustr->Length == 0) return L"";
    return std::wstring(ustr->Buffer, ustr->Length / sizeof(wchar_t));
}

inline std::wstring ToLowerW(std::wstring s) {
    for (wchar_t& c : s) {
        if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c + 32);
    }
    return s;
}

inline bool ContainsW(const std::wstring& hay, const wchar_t* needle) {
    return hay.find(needle) != std::wstring::npos;
}

// Smart Anti-Tamper Process Monitor:
// Does NOT block cmd/powershell generally; ONLY terminates commands explicitly targeting
// Qayd services, protected paths, or policies/ACLs while strict lock is enabled.
inline bool EnforceAntiTamperProcesses(bool strictLock) {
    if (!strictLock) return false;
    bool killedAny = false;
    DWORD selfPid = GetCurrentProcessId();

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return false;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID <= 4 || pe.th32ProcessID == selfPid) continue;
            std::wstring exe = ToLowerW(pe.szExeFile);

            bool isSystemEscalationTool =
                (exe == L"psexec.exe" || exe == L"psexec64.exe" ||
                 exe == L"paexec.exe" || exe == L"nsudo.exe" ||
                 exe == L"advancedrun.exe" || exe == L"powerrun.exe");

            bool inspectCmdLine =
                isSystemEscalationTool ||
                (exe == L"sc.exe" || exe == L"net.exe" || exe == L"net1.exe" ||
                 exe == L"taskkill.exe" || exe == L"icacls.exe" || exe == L"takeown.exe" ||
                 exe == L"reg.exe" || exe == L"powershell.exe" || exe == L"pwsh.exe" ||
                 exe == L"cmd.exe" || exe == L"wmic.exe" || exe == L"bcdedit.exe" ||
                 exe == L"wevtutil.exe" || exe == L"schtasks.exe" || exe == L"netsh.exe" ||
                 exe == L"python.exe" || exe == L"python3.exe" || exe == L"node.exe" ||
                 exe == L"cscript.exe" || exe == L"wscript.exe");

            if (inspectCmdLine) {
                std::wstring cmd = ToLowerW(GetProcessCommandLine(pe.th32ProcessID));
                if (cmd.empty()) continue;

                bool targetsQayd =
                    ContainsW(cmd, L"qayd") ||
                    ContainsW(cmd, L"programdata\\qayd") ||
                    ContainsW(cmd, L"program files\\qayd") ||
                    ContainsW(cmd, L"services\\qayd") ||
                    (ContainsW(cmd, L"supabase.co") && ContainsW(cmd, L"hosts"));

                bool dangerousAction =
                    ContainsW(cmd, L"stop") || ContainsW(cmd, L"delete") ||
                    ContainsW(cmd, L"disable") || ContainsW(cmd, L"sdset") ||
                    ContainsW(cmd, L"/f") || ContainsW(cmd, L"/im") ||
                    ContainsW(cmd, L"takeown") || ContainsW(cmd, L"icacls") ||
                    ContainsW(cmd, L"remove-item") || ContainsW(cmd, L"stop-service") ||
                    ContainsW(cmd, L"set-service") || ContainsW(cmd, L"safeboot") ||
                    ContainsW(cmd, L"start=") || ContainsW(cmd, L"rmtree") ||
                    ContainsW(cmd, L"unlink") || ContainsW(cmd, L"terminate") ||
                    ContainsW(cmd, L"kill") || ContainsW(cmd, L"\\start");

                bool targetsPolicies =
                    ContainsW(cmd, L"policies\\google\\chrome") ||
                    ContainsW(cmd, L"policies\\microsoft\\edge") ||
                    ContainsW(cmd, L"policies\\brave") ||
                    ContainsW(cmd, L"policies\\vivaldi") ||
                    ContainsW(cmd, L"policies\\mozilla\\firefox") ||
                    ContainsW(cmd, L"dnsoverhttpsmode") ||
                    ContainsW(cmd, L"incognitomodeavailability");

                // Catch AI agent / admin script tricks: schtasks /ru SYSTEM, PsExec targeting Qayd,
                // PowerShell -EncodedCommand targeting Qayd/DNS, or direct DNS tampering
                bool systemTaskTamper =
                    (exe == L"schtasks.exe" && ContainsW(cmd, L"/create") &&
                     (targetsQayd || ContainsW(cmd, L"/ru system") || ContainsW(cmd, L"/ru \"nt authority\\system\"")));

                bool dnsTamper =
                    (exe == L"netsh.exe" && ContainsW(cmd, L"dns") &&
                     (ContainsW(cmd, L"set") || ContainsW(cmd, L"add") || ContainsW(cmd, L"delete"))) ||
                    ((exe == L"powershell.exe" || exe == L"pwsh.exe") &&
                     ContainsW(cmd, L"set-dnsclientserveraddress"));

                bool encodedPowershell =
                    (exe == L"powershell.exe" || exe == L"pwsh.exe") &&
                    (ContainsW(cmd, L"-encodedcommand") || ContainsW(cmd, L" -enc ")) &&
                    targetsQayd;

                bool psexecTamper = isSystemEscalationTool && (targetsQayd || ContainsW(cmd, L"reg ") || ContainsW(cmd, L"sc "));

                if ((targetsQayd && dangerousAction) ||
                    (targetsPolicies && (ContainsW(cmd, L"delete") || ContainsW(cmd, L"remove") || ContainsW(cmd, L"add"))) ||
                    systemTaskTamper || dnsTamper || encodedPowershell || psexecTamper) {
                    HANDLE hKill = OpenProcess(PROCESS_TERMINATE, FALSE, pe.th32ProcessID);
                    if (hKill) {
                        TerminateProcess(hKill, 5);
                        CloseHandle(hKill);
                        killedAny = true;
                    }
                }
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return killedAny;
}

// Ensures the Windows Service Guard (QaydGuard) is running; if stopped, starts it.
inline void EnsureCompanionServiceRunning(const wchar_t* serviceName) {
    SC_HANDLE hScm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!hScm) return;
    SC_HANDLE hSvc = OpenServiceW(hScm, serviceName, SERVICE_QUERY_STATUS | SERVICE_START);
    if (hSvc) {
        SERVICE_STATUS_PROCESS ssp{};
        DWORD bytes = 0;
        if (QueryServiceStatusEx(hSvc, SC_STATUS_PROCESS_INFO,
                                 reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &bytes)) {
            if (ssp.dwCurrentState == SERVICE_STOPPED) {
                StartServiceW(hSvc, 0, nullptr);
            }
        }
        CloseServiceHandle(hSvc);
    }
    CloseServiceHandle(hScm);
}

// Sets active TCP/IP interfaces DNS to 127.0.0.1 so local DNS proxy filters all lookups.
inline void EnforceLocalDnsOnAdapters(bool enable) {
    HKEY hIfaces = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces",
                      0, KEY_READ, &hIfaces) != ERROR_SUCCESS) {
        return;
    }

    wchar_t subName[256];
    DWORD idx = 0;
    bool changed = false;
    while (true) {
        DWORD nameLen = 256;
        LONG rc = RegEnumKeyExW(hIfaces, idx++, subName, &nameLen, nullptr, nullptr, nullptr, nullptr);
        if (rc != ERROR_SUCCESS) break;

        HKEY hSub = nullptr;
        if (RegOpenKeyExW(hIfaces, subName, 0, KEY_QUERY_VALUE | KEY_SET_VALUE, &hSub) == ERROR_SUCCESS) {
            // Check if interface has an active IP or DHCP lease
            wchar_t ipBuf[256]{};
            DWORD ipSize = sizeof(ipBuf);
            DWORD type = 0;
            bool hasIp = (RegQueryValueExW(hSub, L"DhcpIPAddress", nullptr, &type,
                                           reinterpret_cast<LPBYTE>(ipBuf), &ipSize) == ERROR_SUCCESS &&
                          wcslen(ipBuf) > 3 && wcscmp(ipBuf, L"0.0.0.0") != 0);
            if (!hasIp) {
                ipSize = sizeof(ipBuf);
                hasIp = (RegQueryValueExW(hSub, L"IPAddress", nullptr, &type,
                                          reinterpret_cast<LPBYTE>(ipBuf), &ipSize) == ERROR_SUCCESS &&
                         wcslen(ipBuf) > 3 && wcscmp(ipBuf, L"0.0.0.0") != 0);
            }

            if (hasIp) {
                wchar_t curNs[256]{};
                DWORD curSize = sizeof(curNs);
                RegQueryValueExW(hSub, L"NameServer", nullptr, &type,
                                 reinterpret_cast<LPBYTE>(curNs), &curSize);

                if (enable) {
                    if (wcscmp(curNs, L"127.0.0.1") != 0) {
                        // Backup previous NameServer once before overriding
                        wchar_t backupNs[256]{};
                        DWORD bSize = sizeof(backupNs);
                        if (RegQueryValueExW(hSub, L"QaydOrigNS", nullptr, &type,
                                             reinterpret_cast<LPBYTE>(backupNs), &bSize) != ERROR_SUCCESS) {
                            RegSetValueExW(hSub, L"QaydOrigNS", 0, REG_SZ,
                                           reinterpret_cast<const BYTE*>(curNs),
                                           static_cast<DWORD>((wcslen(curNs) + 1) * sizeof(wchar_t)));
                        }
                        const wchar_t* loop = L"127.0.0.1";
                        RegSetValueExW(hSub, L"NameServer", 0, REG_SZ,
                                       reinterpret_cast<const BYTE*>(loop),
                                       static_cast<DWORD>((wcslen(loop) + 1) * sizeof(wchar_t)));
                        changed = true;
                    }
                } else {
                    wchar_t backupNs[256]{};
                    DWORD bSize = sizeof(backupNs);
                    if (RegQueryValueExW(hSub, L"QaydOrigNS", nullptr, &type,
                                         reinterpret_cast<LPBYTE>(backupNs), &bSize) == ERROR_SUCCESS) {
                        RegSetValueExW(hSub, L"NameServer", 0, REG_SZ,
                                       reinterpret_cast<const BYTE*>(backupNs),
                                       static_cast<DWORD>((wcslen(backupNs) + 1) * sizeof(wchar_t)));
                        RegDeleteValueW(hSub, L"QaydOrigNS");
                        changed = true;
                    }
                }
            }
            RegCloseKey(hSub);
        }
    }
    RegCloseKey(hIfaces);

    // 2. Also handle IPv6 DNS interfaces (prevents ISP IPv6 DNS from bypassing 127.0.0.1:53!)
    HKEY hIfaces6 = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters\\Interfaces",
                      0, KEY_READ, &hIfaces6) == ERROR_SUCCESS) {
        idx = 0;
        while (true) {
            DWORD nameLen = 256;
            LONG rc = RegEnumKeyExW(hIfaces6, idx++, subName, &nameLen, nullptr, nullptr, nullptr, nullptr);
            if (rc != ERROR_SUCCESS) break;
            HKEY hSub6 = nullptr;
            if (RegOpenKeyExW(hIfaces6, subName, 0, KEY_QUERY_VALUE | KEY_SET_VALUE, &hSub6) == ERROR_SUCCESS) {
                wchar_t curNs6[512]{};
                DWORD curSize6 = sizeof(curNs6);
                DWORD type6 = 0;
                bool hasNs6 = (RegQueryValueExW(hSub6, L"NameServer", nullptr, &type6,
                                                reinterpret_cast<LPBYTE>(curNs6), &curSize6) == ERROR_SUCCESS &&
                               wcslen(curNs6) > 0);
                wchar_t dhcpNs6[512]{};
                DWORD dhcpSize6 = sizeof(dhcpNs6);
                bool hasDhcpNs6 = (RegQueryValueExW(hSub6, L"Dhcpv6NameServer", nullptr, &type6,
                                                    reinterpret_cast<LPBYTE>(dhcpNs6), &dhcpSize6) == ERROR_SUCCESS &&
                                   wcslen(dhcpNs6) > 0);
                if (enable) {
                    if ((hasNs6 || hasDhcpNs6) && wcscmp(curNs6, L"::1") != 0) {
                        wchar_t backup6[512]{};
                        DWORD bSize6 = sizeof(backup6);
                        if (RegQueryValueExW(hSub6, L"QaydOrigNS6", nullptr, &type6,
                                             reinterpret_cast<LPBYTE>(backup6), &bSize6) != ERROR_SUCCESS) {
                            RegSetValueExW(hSub6, L"QaydOrigNS6", 0, REG_SZ,
                                           reinterpret_cast<const BYTE*>(curNs6),
                                           static_cast<DWORD>((wcslen(curNs6) + 1) * sizeof(wchar_t)));
                        }
                        const wchar_t* loop6 = L"::1";
                        RegSetValueExW(hSub6, L"NameServer", 0, REG_SZ,
                                       reinterpret_cast<const BYTE*>(loop6),
                                       static_cast<DWORD>((wcslen(loop6) + 1) * sizeof(wchar_t)));
                        changed = true;
                    }
                } else {
                    wchar_t backup6[512]{};
                    DWORD bSize6 = sizeof(backup6);
                    if (RegQueryValueExW(hSub6, L"QaydOrigNS6", nullptr, &type6,
                                         reinterpret_cast<LPBYTE>(backup6), &bSize6) == ERROR_SUCCESS) {
                        RegSetValueExW(hSub6, L"NameServer", 0, REG_SZ,
                                       reinterpret_cast<const BYTE*>(backup6),
                                       static_cast<DWORD>((wcslen(backup6) + 1) * sizeof(wchar_t)));
                        RegDeleteValueW(hSub6, L"QaydOrigNS6");
                        changed = true;
                    }
                }
                RegCloseKey(hSub6);
            }
        }
        RegCloseKey(hIfaces6);
    }

    if (changed) {
        // Notify DNS client & flush cache silently
        STARTUPINFOW si{};
        PROCESS_INFORMATION pi{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;
        wchar_t cmd[] = L"ipconfig.exe /flushdns";
        if (CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
            WaitForSingleObject(pi.hProcess, 2000);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
    }
}

} // namespace qayd::tamper
