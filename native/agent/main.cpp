#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <objbase.h>
#include <uiautomation.h>
#include <tlhelp32.h>

#include "../common/config_model.hpp"
#include "../common/config_serializer.hpp"
#include "../common/json_lite.hpp"

#include <algorithm>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace {

constexpr wchar_t kConfigPath[] = L"C:\\ProgramData\\Qayd\\config.json";
constexpr wchar_t kUninstallFlag[] = L"C:\\ProgramData\\Qayd\\uninstall_authorized.flag";
constexpr wchar_t kUiExePath[] = L"C:\\Program Files\\Qayd\\QaydUI.exe";

std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return "";
    int len = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (len <= 0) return "";
    std::string out(len, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), len, nullptr, nullptr);
    return out;
}

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return L"";
    int len = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (len <= 0) return L"";
    std::wstring out(len, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), len);
    return out;
}

std::string ExtractDomainFromUrlLikeText(const std::string& text) {
    std::string s = text;
    auto posScheme = s.find("://");
    if (posScheme != std::string::npos) {
        s = s.substr(posScheme + 3);
    }
    auto posSlash = s.find_first_of("/?# :");
    if (posSlash != std::string::npos) {
        s = s.substr(0, posSlash);
    }
    // Check if looks like a domain
    if (s.find('.') == std::string::npos || s.size() < 4) return "";
    return qayd::model::NormalizeHost(s);
}

std::string GetProcessNameByPid(DWORD pid, std::wstring* outFullPath = nullptr) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return "";
    wchar_t buf[MAX_PATH * 2]{};
    DWORD len = static_cast<DWORD>(std::size(buf));
    std::string exeName;
    if (QueryFullProcessImageNameW(h, 0, buf, &len)) {
        fs::path p(buf);
        if (outFullPath) *outFullPath = p.wstring();
        exeName = WideToUtf8(p.filename().wstring());
    }
    CloseHandle(h);
    return exeName;
}

bool CallPipeLine(const std::string& reqLine, std::string& outResp) {
    outResp.clear();
    if (!WaitNamedPipeW(L"\\\\.\\pipe\\QaydCore", 500)) return false;
    HANDLE h = CreateFileW(L"\\\\.\\pipe\\QaydCore", GENERIC_READ | GENERIC_WRITE,
                           0, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    WriteFile(h, reqLine.data(), static_cast<DWORD>(reqLine.size()), &written, nullptr);
    char buf[4096];
    DWORD bytesRead = 0;
    while (ReadFile(h, buf, sizeof(buf), &bytesRead, nullptr) && bytesRead > 0) {
        outResp.append(buf, bytesRead);
        if (outResp.find('\n') != std::string::npos) break;
    }
    CloseHandle(h);
    return !outResp.empty();
}

void RecordAgentEvent(const std::string& reason, const std::string& detail) {
    qayd::json::Object req;
    req["cmd"] = "RECORD_EVENT";
    req["source"] = "agent";
    req["reason"] = reason;
    req["detail"] = detail;
    std::string line = qayd::json::Dump(qayd::json::Value(std::move(req)), 0) + "\n";
    std::string resp;
    CallPipeLine(line, resp);
}

void ShowBlockOverlay(const std::string& reason, const std::string& detail, const qayd::model::ShieldConfig& cfg) {
    RecordAgentEvent(reason, detail);

    // Respect user's free UX preference: silent close without any block screen!
    if (!cfg.showBlockScreen) {
        return;
    }

    static auto lastOverlay = std::chrono::steady_clock::now() - std::chrono::seconds(10);
    auto now = std::chrono::steady_clock::now();
    if (now - lastOverlay < std::chrono::milliseconds(1500)) return;
    lastOverlay = now;

    fs::path uiPath(kUiExePath);
    if (!fs::exists(uiPath)) {
        wchar_t selfPath[MAX_PATH]{};
        GetModuleFileNameW(nullptr, selfPath, MAX_PATH);
        uiPath = fs::path(selfPath).parent_path() / L"QaydUI.exe";
    }
    if (!fs::exists(uiPath)) return;

    std::wstring args = L"\"" + uiPath.wstring() + L"\" --overlay --reason \"" +
                        Utf8ToWide(reason) + L"\" --detail \"" + Utf8ToWide(detail) +
                        L"\" --quote \"" + Utf8ToWide(cfg.motivationalMessage) + L"\"";

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (CreateProcessW(uiPath.c_str(), args.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
}

void CloseBrowserTabOrMinimizeWindow(HWND hwnd, bool isBrowser) {
    if (!hwnd) return;
    if (isBrowser) {
        // Send Ctrl+W to close offending tab cleanly
        SetForegroundWindow(hwnd);
        INPUT inputs[4]{};
        inputs[0].type = INPUT_KEYBOARD; inputs[0].ki.wVk = VK_CONTROL;
        inputs[1].type = INPUT_KEYBOARD; inputs[1].ki.wVk = 'W';
        inputs[2].type = INPUT_KEYBOARD; inputs[2].ki.wVk = 'W'; inputs[2].ki.dwFlags = KEYEVENTF_KEYUP;
        inputs[3].type = INPUT_KEYBOARD; inputs[3].ki.wVk = VK_CONTROL; inputs[3].ki.dwFlags = KEYEVENTF_KEYUP;
        SendInput(4, inputs, sizeof(INPUT));
    } else {
        ShowWindow(hwnd, SW_MINIMIZE);
    }
}

bool IsKnownBrowserExe(const std::string& procLower) {
    static const std::set<std::string> kAllBrowsers = {
        "chrome.exe", "msedge.exe", "firefox.exe",
        "opera.exe", "opera_gx.exe", "launcher.exe",
        "brave.exe", "vivaldi.exe", "tor.exe",
        "waterfox.exe", "librewolf.exe", "palemoon.exe",
        "yandex.exe", "browser.exe", "ucbrowser.exe",
        "maxthon.exe", "seamonkey.exe", "chromium.exe",
        "whale.exe", "arc.exe", "zen.exe",
        "duckduckgo.exe", "dragon.exe", "iron.exe",
        "centbrowser.exe", "slimjet.exe", "falkon.exe",
        "k-meleon.exe", "basilisk.exe", "floorp.exe"
    };
    return kAllBrowsers.count(procLower) > 0;
}

bool IsAllowedBrowser(const std::string& procLower, const qayd::model::ShieldConfig& cfg) {
    for (const auto& b : cfg.allowedBrowsers) {
        if (qayd::model::ToLowerAscii(b) == procLower) return true;
    }
    return false;
}

bool IsSystemEssentialProcess(const std::string& procLower) {
    static const std::set<std::string> kEssentials = {
        // Core Windows Shell & Qayd
        "explorer.exe", "shellexperiencehost.exe", "searchhost.exe", "startmenuexperiencehost.exe",
        "searchapp.exe", "runtimebroker.exe", "sihost.exe", "smartscreen.exe",
        "openwith.exe", "pickerhost.exe", "backgroundtaskhost.exe", "dllhost.exe",
        "conhost.exe", "consent.exe", "wt.exe", "windowspackagemanagerserver.exe",
        "sechealthui.exe", "securityhealthsystray.exe", "windowssecurity.exe",
        "widgets.exe", "widgetservice.exe", "msedgewebview2.exe",
        "lockapp.exe", "dwm.exe", "csrss.exe", "winlogon.exe", "taskhostw.exe",
        "qaydui.exe", "qaydagent.exe", "qaydservice.exe", "qaydguard.exe",
        "applicationframehost.exe", "systemsettings.exe", "textinputhost.exe", "ctfmon.exe",
        // Built-in Microsoft Store / System utilities (live in C:\Program Files\WindowsApps\)
        "snippingtool.exe", "screenclippinghost.exe", "screensketch.exe",
        "notepad.exe", "calculatorapp.exe", "calc.exe", "mspaint.exe",
        "photos.exe", "photosapp.exe", "microsoft.photos.exe",
        "windowsterminal.exe", "windowscamera.exe", "mediaplayer.exe",
        "soundrec.exe", "time.exe", "clock.exe", "alarms.exe",
        "microsoft.notes.exe", "stickynotes.exe", "quickassist.exe",
        "taskmgr.exe", "mmc.exe", "control.exe", "ms-teams.exe", "phoneexperiencehost.exe"
    };
    return kEssentials.count(procLower) > 0;
}

bool IsFocusScheduleActive(const qayd::model::ShieldConfig& cfg, std::set<std::string>& outWhitelist) {
    outWhitelist.clear();
    if (!cfg.protectionEnabled) return false;

    std::time_t t = std::time(nullptr);
    std::tm localTm{};
    localtime_s(&localTm, &t);
    int wdayBit = 1 << localTm.tm_wday;
    int nowMins = localTm.tm_hour * 60 + localTm.tm_min;

    uint64_t nowEp = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
    bool active = cfg.focusModeForceEnabled &&
                  (cfg.focusActiveUntilEpoch == 0 || nowEp < cfg.focusActiveUntilEpoch);
    for (const auto& sched : cfg.focusSchedules) {
        if (!sched.enabled) continue;
        if ((sched.daysMask & wdayBit) == 0) continue;
        bool inWindow = false;
        if (sched.startMinutes <= sched.endMinutes) {
            inWindow = (nowMins >= sched.startMinutes && nowMins < sched.endMinutes);
        } else {
            // Overnight window e.g. 22:30 -> 06:00
            inWindow = (nowMins >= sched.startMinutes || nowMins < sched.endMinutes);
        }
        if (inWindow) {
            active = true;
            for (const auto& w : sched.whitelistedApps) {
                outWhitelist.insert(qayd::model::ToLowerAscii(w));
            }
        }
    }
    return active;
}

bool IsVirtualMachineExe(const std::string& procLower) {
    static const std::set<std::string> kVms = {
        "virtualbox.exe", "virtualboxvm.exe", "vboxheadless.exe", "vboxsvc.exe",
        "vmware.exe", "vmware-vmx.exe", "vmware-view.exe", "vmconnect.exe",
        "wsl.exe", "wslhost.exe", "windowssandbox.exe", "windowssandboxclient.exe",
        "qemu-system-x86_64.exe", "qemu-system-aarch64.exe", "qemu-system-i386.exe",
        "docker desktop.exe", "memu.exe", "bluestacks.exe", "hd-player.exe",
        "nox.exe", "ldplayer.exe", "dnplayer.exe"
    };
    return kVms.count(procLower) > 0;
}

bool IsVpnExe(const std::string& procLower) {
    static const std::set<std::string> kVpns = {
        "cloudflare warp.exe", "warp-svc.exe", "protonvpn.exe", "protonvpnservice.exe",
        "nordvpn.exe", "nordvpn-service.exe", "expressvpn.exe", "windscribe.exe",
        "windscribeservice.exe", "psiphon3.exe", "psiphon-tunnel-core.exe",
        "mullvad-vpn.exe", "mullvad-daemon.exe", "hotspotshield.exe",
        "cyberghost.exe", "surfshark.exe", "pia-client.exe", "openvpn.exe",
        "openvpn-gui.exe", "wireguard.exe", "tor.exe", "v2ray.exe", "v2rayn.exe",
        "clash.exe", "clash for windows.exe", "shadowsocks.exe", "ultrasurf.exe",
        "betternet.exe", "hideme.exe", "tailscale.exe", "tailscaled.exe"
    };
    return kVpns.count(procLower) > 0;
}

void RecordBlockedNewApp(const std::string& exe, const std::string& fullPath) {
    qayd::json::Object req;
    req["cmd"] = "RECORD_BLOCKED_NEW_APP";
    req["exe"] = exe;
    req["path"] = fullPath;
    std::string line = qayd::json::Dump(qayd::json::Value(std::move(req)), 0) + "\n";
    std::string resp;
    CallPipeLine(line, resp);
}

std::string BrowserKeyForExe(const std::string& procLower) {
    if (procLower == "chrome.exe") return "chrome";
    if (procLower == "msedge.exe") return "edge";
    if (procLower == "brave.exe") return "brave";
    if (procLower == "vivaldi.exe") return "vivaldi";
    if (procLower == "opera.exe" || procLower == "opera_gx.exe") return "opera";
    if (procLower == "firefox.exe") return "firefox";
    return "";
}

bool QueryExtensionStatusViaPipe(bool& outGraceActive, std::set<std::string>& outAliveBrowsers) {
    outGraceActive = false;
    outAliveBrowsers.clear();
    std::string respStr;
    if (!CallPipeLine("{\"cmd\":\"GET_STATUS\"}\n", respStr)) {
        return true; // Do not false-kill if service is temporarily restarting
    }
    qayd::json::Value doc;
    if (!qayd::json::Parse(respStr, doc) || !doc.IsObject()) return true;
    outGraceActive = doc.Get("extReinstallGraceActive").AsBool(false);
    const auto& aliveVal = doc.Get("aliveBrowsers");
    if (aliveVal.IsArray()) {
        for (const auto& item : aliveVal.AsArray()) {
            if (item.IsString()) outAliveBrowsers.insert(qayd::model::ToLowerAscii(item.AsString()));
        }
        return !outAliveBrowsers.empty();
    }
    return doc.Get("extensionAlive").AsBool(false);
}

bool IsAllowedDuringExtReinstallGrace(HWND hwnd,
                                      const std::string& titleUtf8,
                                      const std::vector<std::string>& editValues,
                                      const std::string& detectedDomain) {
    // 1. Always allow native Windows file/folder picker dialogs (#32770) so "Load unpacked" works smoothly!
    wchar_t clsBuf[64]{};
    if (GetClassNameW(hwnd, clsBuf, static_cast<int>(std::size(clsBuf))) > 0) {
        if (wcscmp(clsBuf, L"#32770") == 0) return true;
    }

    // 2. Check every non-empty edit/address-bar value that looks like a URL or domain
    bool sawAnyUrlOrDomain = false;
    for (const auto& rawVal : editValues) {
        std::string val = qayd::model::TrimUtf8(rawVal);
        if (val.empty()) continue;
        std::string lower = qayd::model::ToLowerAscii(val);

        // Ignore localized placeholder hints inside an empty address bar
        if (lower.find("search google") != std::string::npos ||
            lower.find("search or enter") != std::string::npos ||
            val.find("ابحث في") != std::string::npos ||
            val.find("ابحث أو أدخل") != std::string::npos) {
            continue;
        }

        bool isScheme = (lower.find("://") != std::string::npos) ||
                        (lower.rfind("about:", 0) == 0);
        std::string dom = ExtractDomainFromUrlLikeText(val);
        bool isUrlLike = isScheme || !dom.empty();
        if (!isUrlLike) continue;

        sawAnyUrlOrDomain = true;

        // Allow internal browser extension manager pages
        if (lower.rfind("chrome://extensions", 0) == 0 ||
            lower.rfind("edge://extensions", 0) == 0 ||
            lower.rfind("brave://extensions", 0) == 0 ||
            lower.rfind("opera://extensions", 0) == 0 ||
            lower.rfind("vivaldi://extensions", 0) == 0 ||
            (dom.empty() && lower.rfind("extensions", 0) == 0) ||
            lower.rfind("about:addons", 0) == 0) {
            continue;
        }

        // Allow browser home / new tab pages & Qayd block page
        if (lower.rfind("chrome://newtab", 0) == 0 ||
            lower.rfind("chrome://new-tab-page", 0) == 0 ||
            lower.rfind("edge://newtab", 0) == 0 ||
            lower.rfind("brave://newtab", 0) == 0 ||
            lower.rfind("opera://startpage", 0) == 0 ||
            lower.rfind("vivaldi://newtab", 0) == 0 ||
            lower.rfind("vivaldi://startpage", 0) == 0 ||
            lower.rfind("about:newtab", 0) == 0 ||
            lower.rfind("about:home", 0) == 0 ||
            lower.rfind("about:blank", 0) == 0 ||
            (lower.find("extension://") != std::string::npos && lower.find("blocked.html") != std::string::npos)) {
            continue;
        }

        // Any other URL or domain is NOT allowed during the 2-minute reinstall grace window!
        return false;
    }

    if (!detectedDomain.empty()) {
        // Fallback safety if detectedDomain came from focused element outside editValues
        return false;
    }

    if (sawAnyUrlOrDomain) return true;

    // 3. No URL/domain detected: allow empty new-tab / home / extensions / folder dialogs
    std::string titleLower = qayd::model::ToLowerAscii(titleUtf8);
    if (titleLower.find("extensions") != std::string::npos ||
        titleUtf8.find("الإضافات") != std::string::npos ||
        titleUtf8.find("الملحقات") != std::string::npos ||
        titleLower.find("new tab") != std::string::npos ||
        titleUtf8.find("علامة تبويب جديدة") != std::string::npos ||
        titleUtf8.find("تبويب جديد") != std::string::npos ||
        titleUtf8.find("صفحة جديدة") != std::string::npos ||
        titleLower.find("start page") != std::string::npos ||
        titleLower.find("speed dial") != std::string::npos ||
        titleLower.find("home") != std::string::npos ||
        titleUtf8.find("الصفحة الرئيسية") != std::string::npos ||
        titleLower.find("select the extension") != std::string::npos ||
        titleLower.find("select folder") != std::string::npos ||
        titleUtf8.find("تحديد") != std::string::npos ||
        titleUtf8.find("قَيد (Qayd)") != std::string::npos) {
        return true;
    }
    return true;
}

bool EnforceRunningProcesses(const qayd::model::ShieldConfig& cfg,
                             bool& outExtGraceActive,
                             std::set<std::string>& outAliveBrowsers) {
    outExtGraceActive = false;
    outAliveBrowsers.clear();
    if (!cfg.protectionEnabled) return true;

    std::set<std::string> focusWhitelist;
    bool focusActive = IsFocusScheduleActive(cfg, focusWhitelist);

    static std::map<std::string, uint64_t> s_browserMissingSinceTick;
    std::set<std::string> seenEnforcedBrowsers;
    bool extQueryOk = true;
    bool extGraceActive = false;
    std::set<std::string> aliveBrowsers;
    if (cfg.enforceExtensionLock) {
        extQueryOk = QueryExtensionStatusViaPipe(extGraceActive, aliveBrowsers);
        outExtGraceActive = extGraceActive;
        outAliveBrowsers = aliveBrowsers;
    }

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return extQueryOk;

    DWORD mySession = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &mySession);

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            DWORD procSess = 0;
            if (!ProcessIdToSessionId(pe.th32ProcessID, &procSess) || procSess != mySession) continue;

            std::string procName = WideToUtf8(pe.szExeFile);
            std::string procLower = qayd::model::ToLowerAscii(procName);
            if (IsSystemEssentialProcess(procLower)) continue;

            bool shouldTerminate = false;
            std::string reason;
            std::string detail = procName;

            // 1. Unsupported Browser Check
            if (cfg.blockUnsupportedBrowsers && IsKnownBrowserExe(procLower) && !IsAllowedBrowser(procLower, cfg)) {
                shouldTerminate = true;
                reason = "متصفح غير مدعوم (محظور)";
            }

            // 2. Custom Blocked Apps
            if (!shouldTerminate) {
                for (const auto& bApp : cfg.blockedApps) {
                    if (qayd::model::ToLowerAscii(bApp) == procLower) {
                        shouldTerminate = true;
                        reason = "تطبيق محظور";
                        break;
                    }
                }
            }

            // 2b. Virtual Machines & Android Emulators Blocker (optional — off by default for work users)
            if (!shouldTerminate && cfg.blockVirtualMachines && IsVirtualMachineExe(procLower)) {
                shouldTerminate = true;
                reason = "جهاز افتراضي أو محاكي محظور";
            }

            // 2c. VPN & Circumvention Apps Blocker (optional — off by default for work users)
            if (!shouldTerminate && cfg.blockVpnApps && IsVpnExe(procLower)) {
                shouldTerminate = true;
                reason = "تطبيق VPN محظور";
            }

            // 3. Focus Mode Whitelist Enforcement (applies to apps with visible windows or known distracting apps)
            if (!shouldTerminate && focusActive) {
                // In Focus Mode, terminate browsers & blocked apps unless explicitly whitelisted
                if (IsKnownBrowserExe(procLower) && focusWhitelist.count(procLower) == 0) {
                    shouldTerminate = true;
                    reason = "وضع التركيز (Focus Mode)";
                }
            }

            // 4. Per-Browser Extension Heartbeat Enforcement (paused during 2-min restricted reinstall window!)
            std::string brKey = BrowserKeyForExe(procLower);
            if (!shouldTerminate && cfg.enforceExtensionLock &&
                (brKey == "chrome" || brKey == "edge" || brKey == "brave" ||
                 brKey == "vivaldi" || brKey == "opera")) {
                seenEnforcedBrowsers.insert(brKey);
                bool thisBrowserAlive = !extQueryOk ||
                                        aliveBrowsers.count(brKey) > 0 ||
                                        aliveBrowsers.count("other") > 0; // legacy ext fallback
                if (extGraceActive || thisBrowserAlive) {
                    s_browserMissingSinceTick.erase(brKey);
                } else {
                    auto& since = s_browserMissingSinceTick[brKey];
                    if (since == 0) {
                        since = GetTickCount64();
                    } else if ((GetTickCount64() - since) > 8000ULL) {
                        shouldTerminate = true;
                        reason = "إضافة الحماية في المتصفح معطّلة أو محذوفة";
                        detail = procName + " — أعد تفعيل إضافة قَيد من صفحة الإضافات";
                    }
                }
            }

            if (shouldTerminate) {
                HANDLE hKill = OpenProcess(PROCESS_TERMINATE, FALSE, pe.th32ProcessID);
                if (hKill) {
                    TerminateProcess(hKill, 1);
                    CloseHandle(hKill);
                    ShowBlockOverlay(reason, detail, cfg);
                }
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    for (auto it = s_browserMissingSinceTick.begin(); it != s_browserMissingSinceTick.end(); ) {
        if (seenEnforcedBrowsers.count(it->first) == 0) it = s_browserMissingSinceTick.erase(it);
        else ++it;
    }
    return extQueryOk;
}

bool IsSafeInternalBrowserUrl(const std::string& rawUrl) {
    std::string lower = qayd::model::ToLowerAscii(qayd::model::TrimUtf8(rawUrl));
    if (lower.empty()) return false;
    static const char* const kPrefixes[] = {
        "chrome://newtab", "chrome://new-tab-page", "chrome://extensions",
        "chrome://settings", "chrome://downloads", "chrome://bookmarks",
        "chrome://apps", "chrome://whats-new", "chrome://flags",
        "chrome-untrusted://new-tab-page",
        "edge://newtab", "edge://extensions", "edge://settings", "edge://downloads",
        "brave://newtab", "brave://extensions", "brave://settings", "brave://downloads",
        "opera://startpage", "opera://extensions", "opera://settings",
        "vivaldi://newtab", "vivaldi://startpage", "vivaldi://extensions", "vivaldi://settings",
        "about:newtab", "about:home", "about:blank", "about:addons", "about:preferences"
    };
    for (const char* p : kPrefixes) {
        if (lower.rfind(p, 0) == 0) return true;
    }
    if (lower.find("extension://") != std::string::npos &&
        lower.find("blocked.html") != std::string::npos) {
        return true;
    }
    return false;
}

bool IsSafeInternalBrowserPage(const std::string& titleUtf8,
                               const std::vector<std::string>& editValues,
                               const std::string& detectedDomain) {
    // Never treat a page with an actual web domain or http(s) URL as internal
    if (!detectedDomain.empty()) return false;
    bool sawHttpUrl = false;
    bool sawSafeInternalUrl = false;
    for (const auto& rawVal : editValues) {
        std::string val = qayd::model::TrimUtf8(rawVal);
        if (val.empty()) continue;
        std::string lower = qayd::model::ToLowerAscii(val);
        if (lower.rfind("http://", 0) == 0 || lower.rfind("https://", 0) == 0) {
            sawHttpUrl = true;
            break;
        }
        if (IsSafeInternalBrowserUrl(lower)) {
            sawSafeInternalUrl = true;
        }
    }
    if (sawHttpUrl) return false;
    if (sawSafeInternalUrl) return true;

    // Fallback when browser hides the URL (e.g. empty address bar on New Tab / Extensions)
    std::string titleLower = qayd::model::ToLowerAscii(titleUtf8);
    return titleLower.find("new tab") != std::string::npos ||
           titleUtf8.find("علامة تبويب جديدة") != std::string::npos ||
           titleUtf8.find("تبويب جديد") != std::string::npos ||
           titleUtf8.find("صفحة جديدة") != std::string::npos ||
           titleLower.find("start page") != std::string::npos ||
           titleLower.find("speed dial") != std::string::npos ||
           titleLower.find("extensions") != std::string::npos ||
           titleUtf8.find("الإضافات") != std::string::npos ||
           titleUtf8.find("الملحقات") != std::string::npos;
}

std::string CollectDocumentText(IUIAutomation* uia, IUIAutomationElement* rootElem, int maxChars = 80000) {
    if (!uia || !rootElem) return "";
    std::string result;

    // 1. Fast path: UIA_DocumentControlTypeId via TextPattern (Chrome, Edge, Brave, Opera, Vivaldi, Firefox)
    VARIANT varDoc;
    VariantInit(&varDoc);
    varDoc.vt = VT_I4;
    varDoc.lVal = UIA_DocumentControlTypeId;
    IUIAutomationCondition* docCond = nullptr;
    if (SUCCEEDED(uia->CreatePropertyCondition(UIA_ControlTypePropertyId, varDoc, &docCond)) && docCond) {
        IUIAutomationElementArray* docs = nullptr;
        if (SUCCEEDED(rootElem->FindAll(TreeScope_Descendants, docCond, &docs)) && docs) {
            int len = 0;
            docs->get_Length(&len);
            for (int i = 0; i < std::min(len, 10) && static_cast<int>(result.size()) < maxChars; ++i) {
                IUIAutomationElement* doc = nullptr;
                if (SUCCEEDED(docs->GetElement(i, &doc)) && doc) {
                    // Skip offscreen/hidden documents (e.g. preloaded/inactive tabs)
                    BOOL isOff = FALSE;
                    if (SUCCEEDED(doc->get_CurrentIsOffscreen(&isOff)) && isOff) {
                        doc->Release();
                        continue;
                    }
                    // Skip browser internal safe documents (New Tab, synced tabs card, Extensions, Settings, etc.)
                    IUIAutomationValuePattern* docVal = nullptr;
                    if (SUCCEEDED(doc->GetCurrentPatternAs(UIA_ValuePatternId, IID_PPV_ARGS(&docVal))) && docVal) {
                        BSTR urlBstr = nullptr;
                        bool skipDoc = false;
                        if (SUCCEEDED(docVal->get_CurrentValue(&urlBstr)) && urlBstr) {
                            std::string docUrl = WideToUtf8(urlBstr);
                            SysFreeString(urlBstr);
                            if (IsSafeInternalBrowserUrl(docUrl)) skipDoc = true;
                        }
                        docVal->Release();
                        if (skipDoc) {
                            doc->Release();
                            continue;
                        }
                    }

                    IUIAutomationTextPattern* tp = nullptr;
                    if (SUCCEEDED(doc->GetCurrentPatternAs(UIA_TextPatternId, IID_PPV_ARGS(&tp))) && tp) {
                        IUIAutomationTextRange* range = nullptr;
                        if (SUCCEEDED(tp->get_DocumentRange(&range)) && range) {
                            int remaining = maxChars - static_cast<int>(result.size());
                            BSTR txt = nullptr;
                            if (SUCCEEDED(range->GetText(remaining, &txt)) && txt) {
                                if (!result.empty()) result += "\n";
                                result += WideToUtf8(txt);
                                SysFreeString(txt);
                            }
                            range->Release();
                        }
                        tp->Release();
                    }
                    doc->Release();
                }
            }
            docs->Release();
        }
        docCond->Release();
    }

    // 2. Fallback: scan visible UIA_TextControlTypeId nodes if Document TextPattern returned nothing
    if (result.empty()) {
        VARIANT varText;
        VariantInit(&varText);
        varText.vt = VT_I4;
        varText.lVal = UIA_TextControlTypeId;
        IUIAutomationCondition* txtCond = nullptr;
        if (SUCCEEDED(uia->CreatePropertyCondition(UIA_ControlTypePropertyId, varText, &txtCond)) && txtCond) {
            IUIAutomationElementArray* texts = nullptr;
            if (SUCCEEDED(rootElem->FindAll(TreeScope_Descendants, txtCond, &texts)) && texts) {
                int len = 0;
                texts->get_Length(&len);
                for (int i = 0; i < std::min(len, 250) && static_cast<int>(result.size()) < maxChars; ++i) {
                    IUIAutomationElement* te = nullptr;
                    if (SUCCEEDED(texts->GetElement(i, &te)) && te) {
                        BOOL isOff = FALSE;
                        if (SUCCEEDED(te->get_CurrentIsOffscreen(&isOff)) && isOff) {
                            te->Release();
                            continue;
                        }
                        BSTR nm = nullptr;
                        if (SUCCEEDED(te->get_CurrentName(&nm)) && nm) {
                            if (!result.empty()) result += "\n";
                            result += WideToUtf8(nm);
                            SysFreeString(nm);
                        }
                        te->Release();
                    }
                }
                texts->Release();
            }
            txtCond->Release();
        }
    }

    return result;
}

// Extracts URL from browser UIA tree + focused/visible text + page document text from foreground window
void InspectForegroundWindowUia(IUIAutomation* uia,
                                const qayd::model::ShieldConfig& cfg,
                                bool extGraceActive,
                                const std::set<std::string>& aliveBrowsers) {
    if (!cfg.protectionEnabled || !uia) return;

    HWND hwnd = GetForegroundWindow();
    if (!hwnd) return;

    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid == 0 || pid == GetCurrentProcessId()) return;

    std::wstring fullExePath;
    std::string procName = GetProcessNameByPid(pid, &fullExePath);
    std::string procLower = qayd::model::ToLowerAscii(procName);
    if (IsSystemEssentialProcess(procLower)) return;

    // 1. Focus mode foreground window enforcement for all non-whitelisted user apps
    std::set<std::string> focusWhitelist;
    if (IsFocusScheduleActive(cfg, focusWhitelist)) {
        if (focusWhitelist.count(procLower) == 0) {
            ShowWindow(hwnd, SW_MINIMIZE);
            ShowBlockOverlay("وضع التركيز مفعّل (Focus Mode)", procName + " غير مسموح به حالياً", cfg);
            return;
        }
    }

    // 1b. Newly Installed / Unknown App Guard (active when blockNewApps == true and baseline approvedApps exists)
    if (cfg.blockNewApps && !cfg.approvedApps.empty()) {
        std::wstring pathLower = fullExePath;
        for (wchar_t& c : pathLower) if (c >= L'A' && c <= L'Z') c += 32;
        bool isWindowsCore = (pathLower.rfind(L"c:\\windows\\", 0) == 0);
        // Never block Qayd itself (including QaydUI.exe.old during self-updates!)
        bool isQaydInstall = (pathLower.rfind(L"c:\\program files\\qayd\\", 0) == 0);
        // Allow official Microsoft built-in Windows Store system packages (e.g. Terminal, Snipping Tool, Notepad, Photos)
        // Publisher suffix __8wekyb3d8bbwe ensures third-party Store apps are NOT auto-bypassed.
        bool isMsStoreSystemApp =
            (pathLower.rfind(L"c:\\program files\\windowsapps\\microsoft.", 0) == 0 &&
             pathLower.find(L"__8wekyb3d8bbwe\\") != std::wstring::npos);
        // Allow Microsoft Edge WebView2 runtime used by QaydUI, Widgets, Teams, Office, etc.
        bool isWebView2 =
            (pathLower.rfind(L"c:\\program files (x86)\\microsoft\\edgewebview\\", 0) == 0 ||
             pathLower.rfind(L"c:\\program files\\microsoft\\edgewebview\\", 0) == 0);
        bool isAllowed = isWindowsCore || isQaydInstall || isMsStoreSystemApp || isWebView2 ||
                         IsAllowedBrowser(procLower, cfg);
        if (!isAllowed) {
            for (const auto& ap : cfg.approvedApps) {
                if (qayd::model::ToLowerAscii(ap) == procLower) { isAllowed = true; break; }
            }
        }
        if (!isAllowed) {
            HANDLE hKill = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
            if (hKill) {
                TerminateProcess(hKill, 1);
                CloseHandle(hKill);
            }
            RecordBlockedNewApp(procName, WideToUtf8(fullExePath));
            ShowBlockOverlay("تطبيق جديد غير معتمد — يمكنك طلب السماح به من شريك الأمان داخل قَيد", procName, cfg);
            return;
        }
    }

    // 2. Window Title check
    wchar_t titleBuf[1024]{};
    GetWindowTextW(hwnd, titleBuf, static_cast<int>(std::size(titleBuf)));
    std::string titleUtf8 = WideToUtf8(titleBuf);
    std::string titleLower = qayd::model::ToLowerAscii(titleUtf8);

    bool isBrowser = IsKnownBrowserExe(procLower);
    // 2a. Instant Incognito / InPrivate window killer (works EVEN before browser restarts for policy!)
    if (isBrowser && cfg.disableIncognito) {
        if (titleLower.find("incognito") != std::string::npos ||
            titleLower.find("inprivate") != std::string::npos ||
            titleUtf8.find("تصفح متخف") != std::string::npos ||
            titleUtf8.find("متخفي") != std::string::npos ||
            titleUtf8.find("نافذة خاصة") != std::string::npos ||
            titleLower.find("private browsing") != std::string::npos) {
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
            ShowBlockOverlay("التصفح الخفي محظور", procName, cfg);
            return;
        }
    }

    // 3. UIA tree inspection for Address Bar URL + Focused/Visible text + Browser Page Content
    std::string detectedDomain;
    std::string collectedText = titleUtf8;
    std::string titleText = titleUtf8;
    std::string focusText;
    std::string editText;
    std::vector<std::string> editValues;
    bool isQaydBlockPage = isBrowser && (
        titleUtf8.find("وقفة هادئة — قَيد") != std::string::npos ||
        titleUtf8.find("قَيد (Qayd)") != std::string::npos
    );
    bool shouldScanDocument = false;

    static HWND s_lastDocHwnd = nullptr;
    static std::string s_lastDocTitle;
    static auto s_lastDocScan = std::chrono::steady_clock::now() - std::chrono::seconds(10);

    IUIAutomationElement* rootElem = nullptr;
    if (SUCCEEDED(uia->ElementFromHandle(hwnd, &rootElem)) && rootElem) {
        // Inspect focused element first (great for search bars, messaging inputs like Telegram/Discord)
        IUIAutomationElement* focusedElem = nullptr;
        if (SUCCEEDED(uia->GetFocusedElement(&focusedElem)) && focusedElem) {
            BSTR nameBstr = nullptr;
            if (SUCCEEDED(focusedElem->get_CurrentName(&nameBstr)) && nameBstr) {
                std::string nm = WideToUtf8(nameBstr);
                collectedText += "\n" + nm;
                focusText += "\n" + nm;
                SysFreeString(nameBstr);
            }
            IUIAutomationValuePattern* valPat = nullptr;
            if (SUCCEEDED(focusedElem->GetCurrentPatternAs(UIA_ValuePatternId, IID_PPV_ARGS(&valPat))) && valPat) {
                BSTR valBstr = nullptr;
                if (SUCCEEDED(valPat->get_CurrentValue(&valBstr)) && valBstr) {
                    std::string valUtf8 = WideToUtf8(valBstr);
                    std::string valDecoded = qayd::model::PercentDecodeUrl(valUtf8);
                    collectedText += "\n" + valUtf8;
                    focusText += "\n" + valUtf8;
                    if (valDecoded != valUtf8) {
                        collectedText += "\n" + valDecoded;
                        focusText += "\n" + valDecoded;
                    }
                    if (detectedDomain.empty()) detectedDomain = ExtractDomainFromUrlLikeText(valUtf8);
                    SysFreeString(valBstr);
                }
                valPat->Release();
            }
            focusedElem->Release();
        }

        // If browser, look for visible Edit controls (address bar) to extract current domain & full URL
        if (isBrowser) {
            VARIANT varEdit;
            VariantInit(&varEdit);
            varEdit.vt = VT_I4;
            varEdit.lVal = UIA_EditControlTypeId;
            IUIAutomationCondition* cond = nullptr;
            if (SUCCEEDED(uia->CreatePropertyCondition(UIA_ControlTypePropertyId, varEdit, &cond)) && cond) {
                IUIAutomationElementArray* edits = nullptr;
                if (SUCCEEDED(rootElem->FindAll(TreeScope_Descendants, cond, &edits)) && edits) {
                    int len = 0;
                    edits->get_Length(&len);
                    for (int i = 0; i < std::min(len, 40); ++i) {
                        IUIAutomationElement* ed = nullptr;
                        if (SUCCEEDED(edits->GetElement(i, &ed)) && ed) {
                            BOOL isOff = FALSE;
                            if (SUCCEEDED(ed->get_CurrentIsOffscreen(&isOff)) && isOff) {
                                ed->Release();
                                continue;
                            }
                            IUIAutomationValuePattern* vp = nullptr;
                            if (SUCCEEDED(ed->GetCurrentPatternAs(UIA_ValuePatternId, IID_PPV_ARGS(&vp))) && vp) {
                                BSTR vb = nullptr;
                                if (SUCCEEDED(vp->get_CurrentValue(&vb)) && vb) {
                                    std::string u = WideToUtf8(vb);
                                    std::string uLower = qayd::model::ToLowerAscii(u);
                                    if (uLower.find("extension://") != std::string::npos &&
                                        uLower.find("blocked.html") != std::string::npos) {
                                        isQaydBlockPage = true;
                                    }
                                    std::string dom = ExtractDomainFromUrlLikeText(u);
                                    if (!dom.empty()) detectedDomain = dom;
                                    editValues.push_back(u);
                                    std::string uDecoded = qayd::model::PercentDecodeUrl(u);
                                    collectedText += "\n" + u;
                                    editText += "\n" + u;
                                    if (uDecoded != u) {
                                        collectedText += "\n" + uDecoded;
                                        editText += "\n" + uDecoded;
                                    }
                                    SysFreeString(vb);
                                }
                                vp->Release();
                            }
                            ed->Release();
                        }
                    }
                    edits->Release();
                }
                cond->Release();
            }

            // Do NOT scan page body on safe browser internal pages (e.g. New Tab / Continue with these tabs / Extensions)
            // Typing a blocked word into the New Tab search box is still blocked immediately via focusText/editText!
            bool isSafeInternal = IsSafeInternalBrowserPage(titleUtf8, editValues, detectedDomain);
            if (!isQaydBlockPage && !isSafeInternal && !cfg.globalKeywords.empty() &&
                !qayd::model::IsKeywordScanningExempted(procName, detectedDomain, cfg)) {
                auto now = std::chrono::steady_clock::now();
                if (hwnd != s_lastDocHwnd || titleUtf8 != s_lastDocTitle ||
                    now - s_lastDocScan >= std::chrono::milliseconds(750)) {
                    shouldScanDocument = true;
                    s_lastDocHwnd = hwnd;
                    s_lastDocTitle = titleUtf8;
                    s_lastDocScan = now;
                }
            }
        }

        // Keep rootElem alive only if we need to scan the browser page document after fast checks
        if (!shouldScanDocument) {
            rootElem->Release();
            rootElem = nullptr;
        }
    }

    auto releaseRoot = [&]() {
        if (rootElem) {
            rootElem->Release();
            rootElem = nullptr;
        }
    };

    if (isQaydBlockPage) {
        releaseRoot();
        return;
    }

    // 3b. Restricted 2-minute reinstall grace window: ONLY allow Extensions & Home/New-Tab pages!
    if (isBrowser && cfg.enforceExtensionLock && extGraceActive) {
        std::string brKey = BrowserKeyForExe(procLower);
        bool thisBrowserHasExt = aliveBrowsers.count(brKey) > 0 || aliveBrowsers.count("other") > 0;
        if (!thisBrowserHasExt && !IsAllowedDuringExtReinstallGrace(hwnd, titleUtf8, editValues, detectedDomain)) {
            releaseRoot();
            CloseBrowserTabOrMinimizeWindow(hwnd, true);
            ShowBlockOverlay("مهلة إعادة تركيب الإضافة — مسموح فقط بصفحة الإضافات والصفحة الرئيسية",
                             detectedDomain.empty() ? procName : detectedDomain, cfg);
            return;
        }
    }

    // 4. Evaluate Blocked Domains & Instant URL Rules
    std::string collectedLower = qayd::model::ToLowerAscii(collectedText);

    if (cfg.blockYouTubeShorts && isBrowser &&
        collectedLower.find("youtube.com/shorts") != std::string::npos) {
        releaseRoot();
        CloseBrowserTabOrMinimizeWindow(hwnd, true);
        ShowBlockOverlay("حظر YouTube Shorts", "youtube.com/shorts", cfg);
        return;
    }

    if (cfg.blockInstagramReels && isBrowser &&
        (collectedLower.find("instagram.com/reels") != std::string::npos ||
         collectedLower.find("instagram.com/reel/") != std::string::npos)) {
        releaseRoot();
        CloseBrowserTabOrMinimizeWindow(hwnd, true);
        ShowBlockOverlay("حظر Instagram Reels", "instagram.com/reels", cfg);
        return;
    }

    if (cfg.blockImageVideoSearch && isBrowser) {
        if (collectedLower.find("tbm=isch") != std::string::npos ||
            collectedLower.find("tbm=vid") != std::string::npos ||
            collectedLower.find("udm=2") != std::string::npos ||
            collectedLower.find("udm=7") != std::string::npos ||
            collectedLower.find("udm=39") != std::string::npos ||
            collectedLower.find("udm=36") != std::string::npos ||
            collectedLower.find("udm=4") != std::string::npos ||
            collectedLower.find("images.google.") != std::string::npos ||
            collectedLower.find("video.google.") != std::string::npos ||
            collectedLower.find("videos.google.") != std::string::npos ||
            collectedLower.find("/imghp") != std::string::npos ||
            collectedLower.find("/videohp") != std::string::npos ||
            collectedLower.find("/shortvideos") != std::string::npos ||
            collectedLower.find("bing.com/images") != std::string::npos ||
            collectedLower.find("bing.com/videos") != std::string::npos ||
            collectedLower.find("search.brave.com/images") != std::string::npos ||
            collectedLower.find("search.brave.com/videos") != std::string::npos ||
            collectedLower.find("search.brave.com/video") != std::string::npos ||
            collectedLower.find("ecosia.org/images") != std::string::npos ||
            collectedLower.find("ecosia.org/videos") != std::string::npos ||
            collectedLower.find("images.search.yahoo.") != std::string::npos ||
            collectedLower.find("video.search.yahoo.") != std::string::npos ||
            (collectedLower.find("yandex.") != std::string::npos && (collectedLower.find("/images") != std::string::npos || collectedLower.find("/video") != std::string::npos)) ||
            (collectedLower.find("qwant.com") != std::string::npos && (collectedLower.find("t=images") != std::string::npos || collectedLower.find("t=videos") != std::string::npos)) ||
            collectedLower.find("ia=images") != std::string::npos ||
            collectedLower.find("ia=videos") != std::string::npos ||
            collectedLower.find("iax=images") != std::string::npos ||
            collectedLower.find("iax=videos") != std::string::npos) {
            releaseRoot();
            CloseBrowserTabOrMinimizeWindow(hwnd, true);
            ShowBlockOverlay("حظر البحث عن الصور والفيديوهات", detectedDomain.empty() ? procName : detectedDomain, cfg);
            return;
        }
    }

    if (cfg.blockWhatsAppChannels) {
        bool isWaApp = (procLower == "whatsapp.exe" || procLower == "whatsapp.root.exe");
        bool isWaChannelUrl = (collectedLower.find("whatsapp.com/channel") != std::string::npos);
        bool isWaChannelUi = isWaApp && (
            collectedLower.find("discover channels") != std::string::npos ||
            collectedLower.find("find channels") != std::string::npos ||
            collectedLower.find("استكشاف القنوات") != std::string::npos ||
            collectedLower.find("البحث عن قنوات") != std::string::npos);
        if (isWaChannelUrl || isWaChannelUi) {
            releaseRoot();
            CloseBrowserTabOrMinimizeWindow(hwnd, IsKnownBrowserExe(procLower));
            ShowBlockOverlay("حظر قنوات واتساب", isWaApp ? "WhatsApp" : "whatsapp.com/channel", cfg);
            return;
        }
    }

    if (cfg.blockTelegramSearch && procLower == "telegram.exe") {
        // Inspect focused element AND visible Telegram Desktop search/global-results cues
        bool triggeredTg = false;
        IUIAutomationElement* foc = nullptr;
        if (SUCCEEDED(uia->GetFocusedElement(&foc)) && foc) {
            BSTR nm = nullptr;
            std::string focName;
            if (SUCCEEDED(foc->get_CurrentName(&nm)) && nm) {
                focName = qayd::model::ToLowerAscii(WideToUtf8(nm));
                SysFreeString(nm);
            }
            IUIAutomationValuePattern* vp = nullptr;
            std::string focVal;
            if (SUCCEEDED(foc->GetCurrentPatternAs(UIA_ValuePatternId, IID_PPV_ARGS(&vp))) && vp) {
                BSTR vb = nullptr;
                if (SUCCEEDED(vp->get_CurrentValue(&vb)) && vb) {
                    focVal = WideToUtf8(vb);
                    SysFreeString(vb);
                }
                vp->Release();
            }
            CONTROLTYPEID ctype = 0;
            foc->get_CurrentControlType(&ctype);
            foc->Release();

            bool isLocalChatSearch =
                (focName.find("in this chat") != std::string::npos) ||
                (focName.find("في هذه المحادثة") != std::string::npos) ||
                (focName.find("messages") != std::string::npos) ||
                (focName.find("الرسائل") != std::string::npos);

            bool isSearchBox = !isLocalChatSearch && (
                focName == "search" || focName == "بحث" || focName == "البحث" ||
                focName.find("search") != std::string::npos ||
                focName.find("بحث") != std::string::npos);

            if (isSearchBox && !focVal.empty()) {
                triggeredTg = true;
            } else if (!isLocalChatSearch && ctype == UIA_EditControlTypeId && !focVal.empty() &&
                       (collectedLower.find("global search") != std::string::npos ||
                        collectedLower.find("بحث عام") != std::string::npos ||
                        collectedLower.find("البحث العام") != std::string::npos ||
                        collectedLower.find("public posts") != std::string::npos ||
                        collectedLower.find("منشورات عامة") != std::string::npos ||
                        collectedLower.find("global results") != std::string::npos ||
                        collectedLower.find("chats and contacts") != std::string::npos ||
                        collectedLower.find("الدردشات وجهات الاتصال") != std::string::npos)) {
                triggeredTg = true;
            }
        }
        if (triggeredTg) {
            releaseRoot();
            // Clear Telegram search text and dismiss overlay with Esc so it never loops
            SetForegroundWindow(hwnd);
            INPUT inputs[6]{};
            inputs[0].type = INPUT_KEYBOARD; inputs[0].ki.wVk = VK_CONTROL;
            inputs[1].type = INPUT_KEYBOARD; inputs[1].ki.wVk = 'A';
            inputs[2].type = INPUT_KEYBOARD; inputs[2].ki.wVk = 'A'; inputs[2].ki.dwFlags = KEYEVENTF_KEYUP;
            inputs[3].type = INPUT_KEYBOARD; inputs[3].ki.wVk = VK_CONTROL; inputs[3].ki.dwFlags = KEYEVENTF_KEYUP;
            inputs[4].type = INPUT_KEYBOARD; inputs[4].ki.wVk = VK_BACK;
            inputs[5].type = INPUT_KEYBOARD; inputs[5].ki.wVk = VK_BACK; inputs[5].ki.dwFlags = KEYEVENTF_KEYUP;
            SendInput(6, inputs, sizeof(INPUT));
            Sleep(30);
            INPUT esc[2]{};
            esc[0].type = INPUT_KEYBOARD; esc[0].ki.wVk = VK_ESCAPE;
            esc[1].type = INPUT_KEYBOARD; esc[1].ki.wVk = VK_ESCAPE; esc[1].ki.dwFlags = KEYEVENTF_KEYUP;
            SendInput(2, esc, sizeof(INPUT));
            ShowBlockOverlay("حظر بحث تيليجرام", "Telegram Global Search", cfg);
            return;
        }
    }

    if (!detectedDomain.empty()) {
        for (const auto& bd : cfg.blockedDomains) {
            if (qayd::model::HostMatchesPattern(detectedDomain, bd)) {
                releaseRoot();
                CloseBrowserTabOrMinimizeWindow(hwnd, IsKnownBrowserExe(procLower));
                ShowBlockOverlay("موقع محظور", detectedDomain, cfg);
                return;
            }
        }
    }

    // 5. Evaluate Scoped Keywords per source so the block screen clearly shows WHERE it matched!
    std::string violationSource;
    std::string violation = qayd::model::FindKeywordViolation(titleText, procName, detectedDomain, cfg);
    if (!violation.empty()) violationSource = "عنوان النافذة";
    if (violation.empty()) {
        violation = qayd::model::FindKeywordViolation(focusText, procName, detectedDomain, cfg);
        if (!violation.empty()) violationSource = "حقل الإدخال النشط";
    }
    if (violation.empty()) {
        violation = qayd::model::FindKeywordViolation(editText, procName, detectedDomain, cfg);
        if (!violation.empty()) violationSource = "شريط العنوان";
    }
    if (violation.empty() && shouldScanDocument && rootElem) {
        // 5b. Scan visible browser page content (catches blocked words already present on real web pages!)
        std::string docText = CollectDocumentText(uia, rootElem, 80000);
        if (!docText.empty()) {
            violation = qayd::model::FindKeywordViolation(docText, procName, detectedDomain, cfg);
            if (!violation.empty()) violationSource = "محتوى الصفحة";
        }
    }
    releaseRoot();

    if (!violation.empty()) {
        CloseBrowserTabOrMinimizeWindow(hwnd, IsKnownBrowserExe(procLower));
        std::string detail = violation + " (" + procName + (violationSource.empty() ? "" : " — " + violationSource) + ")";
        ShowBlockOverlay("كلمة مفتاحية محظورة", detail, cfg);
    }
}

} // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    CoInitializeEx(nullptr, COINIT_MULTITHREADED);

    IUIAutomation* uia = nullptr;
    CoCreateInstance(CLSID_CUIAutomation, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&uia));

    qayd::model::ShieldConfig cfg;
    auto lastReload = std::chrono::steady_clock::now() - std::chrono::seconds(10);

    while (true) {
        if (fs::exists(kUninstallFlag)) {
            break;
        }

        auto now = std::chrono::steady_clock::now();
        if (now - lastReload >= std::chrono::seconds(3)) {
            qayd::config::LoadConfigFromFile(kConfigPath, cfg);
            lastReload = now;
        }

        bool extGraceActive = false;
        std::set<std::string> aliveBrowsers;
        EnforceRunningProcesses(cfg, extGraceActive, aliveBrowsers);
        InspectForegroundWindowUia(uia, cfg, extGraceActive, aliveBrowsers);

        Sleep(350);
    }

    if (uia) uia->Release();
    CoUninitialize();
    return 0;
}
