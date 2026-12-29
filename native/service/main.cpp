#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>

#include "../common/acl_guard.hpp"
#include "../common/config_model.hpp"
#include "../common/config_serializer.hpp"
#include "../common/json_lite.hpp"
#include "../common/version.hpp"
#include "../common/win_crypto.hpp"
#include "accountability.hpp"
#include "dns_proxy.hpp"
#include "event_log.hpp"
#include "local_http.hpp"
#include "partner_sync.hpp"
#include "pipe_ipc.hpp"
#include "tamper_guard.hpp"
#include "update_manager.hpp"

#include <atomic>
#include <deque>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;

namespace {

constexpr wchar_t kServiceName[] = L"QaydService";
constexpr wchar_t kGuardServiceName[] = L"QaydGuard";
constexpr wchar_t kDataDir[] = L"C:\\ProgramData\\Qayd";
constexpr wchar_t kConfigPath[] = L"C:\\ProgramData\\Qayd\\config.json";
constexpr wchar_t kAdultListPath[] = L"C:\\ProgramData\\Qayd\\adult_domains.txt";
constexpr wchar_t kInstallDir[] = L"C:\\Program Files\\Qayd";
constexpr wchar_t kUninstallFlag[] = L"C:\\ProgramData\\Qayd\\uninstall_authorized.flag";
constexpr wchar_t kStatsPath[] = L"C:\\ProgramData\\Qayd\\stats.json";
constexpr wchar_t kExtTokenPath[] = L"C:\\ProgramData\\Qayd\\ext_token.txt";

SERVICE_STATUS_HANDLE g_statusHandle = nullptr;
SERVICE_STATUS g_serviceStatus{};
HANDLE g_stopEvent = nullptr;

std::mutex g_cfgMu;
qayd::model::ShieldConfig g_config;
std::atomic<bool> g_uninstallAuthorized{ false };

qayd::dns::DnsProxy g_dnsProxy;
qayd::http::LocalRulesServer g_httpServer;
qayd::accountability::AccountabilityManager g_accMgr;
qayd::events::EventLog g_eventLog;
qayd::updater::UpdateManager g_updater;
qayd::ipc::PipeServer* g_pipeServerPtr = nullptr;
qayd::partner_sync::PartnerSyncManager* g_partnerSyncPtr = nullptr;
std::string g_extAuthToken;
std::atomic<uint64_t> g_lastTamperEmailTickMs{ 0 };
std::atomic<uint64_t> g_lastViolationEmailTickMs{ 0 };

struct ViolationStamp {
    uint64_t tickMs = 0;
    std::string source;
    std::string reason;
    std::string detail;
    std::string dedupKey;
};
std::mutex g_violationMu;
std::deque<ViolationStamp> g_recentViolations;

std::string BaseDomainForDedup(const std::string& input) {
    std::string s = qayd::model::NormalizeHost(input);
    size_t lastDot = s.rfind('.');
    if (lastDot == std::string::npos || lastDot == 0) return s;
    size_t prevDot = s.rfind('.', lastDot - 1);
    return (prevDot == std::string::npos) ? s : s.substr(prevDot + 1);
}

void SendPartnerAlertAsync(const qayd::model::ShieldConfig& cfg,
                           const std::string& severity,
                           const std::string& category,
                           const std::string& title,
                           const std::string& body) {
    if (!cfg.notifyPartnerOnTamper || cfg.accountability.partnerLinkStatus != "active") {
        return;
    }
    if (g_partnerSyncPtr) {
        g_partnerSyncPtr->EnqueueAlert(severity, category, title, body);
    }
}

void HandleEventAndPartnerAlert(const std::string& source,
                                const std::string& reason,
                                const std::string& detail) {
    g_eventLog.Record(source, reason, detail);

    qayd::model::ShieldConfig cfg;
    {
        std::lock_guard lk(g_cfgMu);
        cfg = g_config;
    }
    if (!cfg.notifyPartnerOnTamper || cfg.accountability.partnerLinkStatus != "active") {
        return;
    }

    uint64_t nowTick = GetTickCount64();

    // 1. Immediate alert on tamper attempt (5-minute cooldown)
    if (source == "tamper") {
        uint64_t prev = g_lastTamperEmailTickMs.load();
        if (prev == 0 || (nowTick - prev) >= 300000ULL) {
            g_lastTamperEmailTickMs.store(nowTick);
            std::string body =
                "رصد برنامج قَيد محاولة للعبث بالحماية أو إيقاف الخدمة وتم إحباطها تلقائياً.\n"
                "التفاصيل: " + reason + " — " + detail;
            SendPartnerAlertAsync(cfg, "critical", "tamper", "تنبيه محاولة عبث بالحماية", body);
        }
        return;
    }

    // 2. Violation alert when 3 or more violations happen within 2 minutes (120s)
    constexpr uint64_t kWindowMs = 120000ULL;
    constexpr uint64_t kCooldownMs = 300000ULL;
    std::string dedupKey = (source == "dns")
                               ? ("dns:" + BaseDomainForDedup(detail))
                               : (source + ":" + reason + ":" + detail);

    std::vector<ViolationStamp> snapshot;
    {
        std::lock_guard lk(g_violationMu);
        while (!g_recentViolations.empty() &&
               (nowTick - g_recentViolations.front().tickMs) > kWindowMs) {
            g_recentViolations.pop_front();
        }

        // Collapse duplicate DNS CDN subdomains / identical burst within 10s
        bool isBurstDup = false;
        for (auto it = g_recentViolations.rbegin(); it != g_recentViolations.rend(); ++it) {
            if ((nowTick - it->tickMs) <= 10000ULL && it->dedupKey == dedupKey) {
                isBurstDup = true;
                break;
            }
        }
        if (!isBurstDup) {
            g_recentViolations.push_back({ nowTick, source, reason, detail, dedupKey });
        }

        if (g_recentViolations.size() >= 3) {
            uint64_t prevAlert = g_lastViolationEmailTickMs.load();
            if (prevAlert == 0 || (nowTick - prevAlert) >= kCooldownMs) {
                g_lastViolationEmailTickMs.store(nowTick);
                snapshot.assign(g_recentViolations.begin(), g_recentViolations.end());
                g_recentViolations.clear();
            }
        }
    }

    if (!snapshot.empty()) {
        std::string body =
            "رصد برنامج قَيد (" + std::to_string(snapshot.size()) +
            ") مخالفات خلال أقل من دقيقتين:\n";
        for (size_t i = 0; i < snapshot.size(); ++i) {
            body += std::to_string(i + 1) + ". " + snapshot[i].reason;
            if (!snapshot[i].detail.empty()) body += " — " + snapshot[i].detail;
            body += "\n";
        }
        SendPartnerAlertAsync(cfg, "warning", "violations", "رصد 3 مخالفات خلال دقيقتين", body);
    }
}

void EnsureDataFiles() {
    fs::create_directories(kDataDir);
    if (!fs::exists(kAdultListPath)) {
        std::ofstream ofs(kAdultListPath, std::ios::binary);
        ofs << "# Qayd Built-in Adult & Circumvention Blocklist\n"
            << "pornhub.com\nxvideos.com\nxnxx.com\nxhamster.com\nredtube.com\n"
            << "youporn.com\nspankbang.com\nbrazzers.com\nonlyfans.com\n"
            << "chaturbate.com\nlivejasmin.com\nstripchat.com\nbongacams.com\n"
            << "rule34.xxx\nnhentai.net\ne-hentai.org\nhanimes.tv\n"
            << "beeg.com\ntube8.com\nporn.com\nsex.com\n";
    }

    qayd::model::ShieldConfig loaded;
    if (!qayd::config::LoadConfigFromFile(kConfigPath, loaded)) {
        loaded = qayd::model::ShieldConfig{};
    }
    qayd::config::EnsureAccountabilityIdentity(loaded);
    qayd::config::SaveConfigToFile(kConfigPath, loaded);

    if (!fs::exists(kStatsPath)) {
        uint64_t nowEp = qayd::accountability::AccountabilityManager::NowEpochSec();
        std::ofstream stf(kStatsPath, std::ios::binary);
        stf << "{\"installEpoch\":" << nowEp << ",\"blockedCount\":0}\n";
    }

    // Generate or load per-install extension heartbeat token (stops blind unauthenticated spoof curls!)
    std::string tok;
    if (fs::exists(kExtTokenPath)) {
        std::ifstream tf(kExtTokenPath, std::ios::binary);
        std::getline(tf, tok);
        while (!tok.empty() && (tok.back() == '\r' || tok.back() == '\n' || tok.back() == ' ')) tok.pop_back();
    }
    if (tok.size() < 32) {
        tok = qayd::crypto::ToHex(qayd::crypto::RandomBytes(16));
        std::ofstream tf(kExtTokenPath, std::ios::binary | std::ios::trunc);
        tf << tok << "\n";
    }
    g_extAuthToken = tok;
    qayd::acl::LockNtfsPath(kExtTokenPath, false);

    // Sync token into extension folder so background.js can authenticate heartbeats
    fs::path extDir = fs::path(kInstallDir) / L"extension";
    if (fs::exists(extDir)) {
        fs::path tokJson = extDir / L"ext_token.json";
        std::ofstream jf(tokJson.c_str(), std::ios::binary | std::ios::trunc);
        if (jf.is_open()) {
            jf << "{\"token\":\"" << tok << "\"}\n";
        }
    }

    std::lock_guard lk(g_cfgMu);
    g_config = loaded;
}

uint64_t ReadInstallEpoch() {
    std::ifstream ifs(kStatsPath, std::ios::binary);
    if (!ifs.is_open()) return qayd::accountability::AccountabilityManager::NowEpochSec();
    std::ostringstream oss;
    oss << ifs.rdbuf();
    qayd::json::Value doc;
    if (qayd::json::Parse(oss.str(), doc) && doc.IsObject()) {
        return static_cast<uint64_t>(doc.Get("installEpoch").AsInt(0));
    }
    return qayd::accountability::AccountabilityManager::NowEpochSec();
}

qayd::model::ShieldConfig GetConfigCopy() {
    std::lock_guard lk(g_cfgMu);
    return g_config;
}

void ApplyConfig(const qayd::model::ShieldConfig& newCfg, bool saveToDisk) {
    {
        std::lock_guard lk(g_cfgMu);
        g_config = newCfg;
    }
    if (saveToDisk) {
        qayd::config::SaveConfigToFile(kConfigPath, newCfg);
    }
    g_dnsProxy.UpdateConfig(newCfg, kAdultListPath);
    g_httpServer.UpdateConfig(newCfg);

    std::wstring extEntry;
    // Read forced Chrome/Edge extension policy entry if present
    fs::path extCrx = fs::path(kInstallDir) / L"extension" / L"extension_id.txt";
    if (fs::exists(extCrx)) {
        std::ifstream ifs(extCrx);
        std::string line;
        std::getline(ifs, line);
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n' || line.back() == ' ')) line.pop_back();
        if (!line.empty()) {
            extEntry.assign(line.begin(), line.end());
        }
    }

    qayd::acl::EnforceBrowserPolicies(
        newCfg.protectionEnabled && newCfg.blockDoH,
        newCfg.protectionEnabled && (newCfg.enforceSafeSearch || newCfg.enforceYouTubeSafeSearch),
        newCfg.protectionEnabled && newCfg.strictTamperLock,
        newCfg.protectionEnabled && newCfg.enforceExtensionLock,
        newCfg.protectionEnabled && newCfg.disableIncognito,
        extEntry);
}

bool PrepareAuthorizedUninstall() {
    g_uninstallAuthorized = true;
    {
        std::ofstream flag(kUninstallFlag, std::ios::trunc);
        flag << "AUTHORIZED\n";
    }
    qayd::tamper::EnforceLocalDnsOnAdapters(false);
    qayd::acl::UnlockServiceRegistryKey(kServiceName);
    qayd::acl::UnlockServiceRegistryKey(kGuardServiceName);
    qayd::acl::UnlockServiceDacl(kServiceName);
    qayd::acl::UnlockServiceDacl(kGuardServiceName);
    qayd::acl::UnregisterSafeBootService(kServiceName);
    qayd::acl::UnregisterSafeBootService(kGuardServiceName);
    qayd::acl::UnlockNtfsPath(kDataDir);
    qayd::acl::UnlockNtfsPath(kInstallDir);

    if (g_stopEvent) SetEvent(g_stopEvent);
    return true;
}

bool IsExeRunning(const wchar_t* exeName);

std::vector<std::string> GetAliveRunningBrowsers(uint64_t& outBestAgeMs) {
    outBestAgeMs = UINT64_MAX;
    std::vector<std::string> alive;
    auto ages = g_httpServer.GetBrowserHeartbeatAgesMs();
    for (const auto& [key, age] : ages) {
        if (age > 18000ULL) continue;
        bool running = false;
        if (key == "chrome") running = IsExeRunning(L"chrome.exe");
        else if (key == "edge") running = IsExeRunning(L"msedge.exe");
        else if (key == "brave") running = IsExeRunning(L"brave.exe");
        else if (key == "opera") running = IsExeRunning(L"opera.exe") || IsExeRunning(L"opera_gx.exe");
        else if (key == "vivaldi") running = IsExeRunning(L"vivaldi.exe");
        else if (key == "firefox") running = IsExeRunning(L"firefox.exe");
        else running = true; // "other" / legacy extension without browser header
        if (running) {
            alive.push_back(key);
            if (age < outBestAgeMs) outBestAgeMs = age;
        }
    }
    return alive;
}

qayd::json::Object BuildStatus() {
    auto cfg = GetConfigCopy();
    qayd::json::Object st;
    st["serviceRunning"] = true;
    st["appVersion"] = qayd::version::kQaydVersion;
    st["dnsProxyRunning"] = g_dnsProxy.IsRunning();
    st["protectionEnabled"] = cfg.protectionEnabled;
    st["strictTamperLock"] = cfg.strictTamperLock;
    st["deviceId"] = cfg.accountability.deviceId;
    st["accountabilityMode"] = cfg.accountability.mode;
    st["partnerPinSet"] = !cfg.accountability.partnerPinHashHex.empty();
    st["partnerLinkStatus"] = cfg.accountability.partnerLinkStatus;
    st["partnerAccountSet"] = !cfg.accountability.deviceTokenEncB64.empty();
    st["partnerSyncOnline"] = g_partnerSyncPtr ? g_partnerSyncPtr->IsOnline() : false;
    st["partnerSyncAgeSec"] = g_partnerSyncPtr ? g_partnerSyncPtr->LastSyncAgeSec() : static_cast<int64_t>(-1);
    st["supabaseConfigured"] = qayd::supabase_cfg::IsSupabaseConfigured();
    st["recoveryCodeSet"] = !cfg.accountability.recoveryCodeHashHex.empty();
    st["partnerName"] = cfg.accountability.partnerName;
    uint64_t nowEp = qayd::accountability::AccountabilityManager::NowEpochSec();
    uint64_t instEp = ReadInstallEpoch();
    st["streakDays"] = static_cast<int64_t>((nowEp >= instEp) ? ((nowEp - instEp) / 86400ULL) : 0ULL);
    st["blockedCount"] = static_cast<int64_t>(g_dnsProxy.GetBlockedCount());
    st["globalKeywordCount"] = static_cast<int64_t>(cfg.globalKeywords.size());
    st["domainExceptionCount"] = static_cast<int64_t>(cfg.domainExceptions.size());
    st["appExceptionCount"] = static_cast<int64_t>(cfg.appExceptions.size());
    st["blockedDomainCount"] = static_cast<int64_t>(cfg.blockedDomains.size());
    st["adultDomainCount"] = static_cast<int64_t>(g_dnsProxy.GetBlockedDomainCount());
    st["recentEventCount"] = static_cast<int64_t>(g_eventLog.Count());
    uint64_t hbAge = UINT64_MAX;
    auto aliveBrowsers = GetAliveRunningBrowsers(hbAge);
    qayd::json::Array aliveArr;
    for (const auto& b : aliveBrowsers) aliveArr.emplace_back(b);
    st["aliveBrowsers"] = qayd::json::Value(std::move(aliveArr));
    st["extensionAlive"] = !aliveBrowsers.empty();
    st["extensionHeartbeatAgeMs"] = (hbAge == UINT64_MAX) ? static_cast<int64_t>(-1) : static_cast<int64_t>(hbAge);
    uint64_t graceUntil = g_pipeServerPtr ? g_pipeServerPtr->GetExtReinstallUntilEpoch() : 0;
    st["extReinstallGraceActive"] = (graceUntil > 0 && nowEp < graceUntil);
    st["extReinstallGraceUntilEpoch"] = static_cast<int64_t>(graceUntil);
    st["extReinstallTargetBrowser"] = g_pipeServerPtr ? g_pipeServerPtr->GetExtReinstallTargetBrowser() : "";
    uint64_t switchRemSec = 0;
    st["unlockedTargetMode"] = g_pipeServerPtr ? g_pipeServerPtr->GetUnlockedTargetMode(switchRemSec) : "";
    st["unlockedTargetModeRemainingSec"] = static_cast<int64_t>(switchRemSec);
    return st;
}

bool IsWindowsServiceRunning(const wchar_t* svcName) {
    bool running = false;
    SC_HANDLE hScm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!hScm) return false;
    SC_HANDLE hSvc = OpenServiceW(hScm, svcName, SERVICE_QUERY_STATUS);
    if (hSvc) {
        SERVICE_STATUS_PROCESS ssp{};
        DWORD bytes = 0;
        if (QueryServiceStatusEx(hSvc, SC_STATUS_PROCESS_INFO,
                                 reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &bytes)) {
            running = (ssp.dwCurrentState == SERVICE_RUNNING);
        }
        CloseServiceHandle(hSvc);
    }
    CloseServiceHandle(hScm);
    return running;
}

bool IsExeRunning(const wchar_t* exeName) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return false;
    bool found = false;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, exeName) == 0) { found = true; break; }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return found;
}

std::string ReadWindowsBuildSummary() {
    HKEY hKey = nullptr;
    std::string build = "unknown";
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                      0, KEY_QUERY_VALUE, &hKey) == ERROR_SUCCESS) {
        wchar_t buf[64]{};
        DWORD sz = sizeof(buf), type = 0;
        if (RegQueryValueExW(hKey, L"CurrentBuildNumber", nullptr, &type,
                             reinterpret_cast<LPBYTE>(buf), &sz) == ERROR_SUCCESS) {
            std::string b;
            for (wchar_t c : buf) { if (c == 0) break; if (c < 128) b.push_back(static_cast<char>(c)); }
            int bn = 0;
            try { bn = std::stoi(b); } catch (...) {}
            build = (bn >= 22000 ? "Windows 11 (Build " : "Windows 10 (Build ") + b + ")";
        }
        RegCloseKey(hKey);
    }
    return build;
}

// Strict privacy allowlist: booleans, counts, and OS build ONLY.
// NEVER includes emails, passwords, hashes, tokens, deviceId, keywords, domains, events, PC name, or username!
qayd::json::Object BuildSafeDiagnostics() {
    auto cfg = GetConfigCopy();
    uint64_t hbAge = UINT64_MAX;
    auto aliveBrowsers = GetAliveRunningBrowsers(hbAge);
    fs::path tokJson = fs::path(kInstallDir) / L"extension" / L"ext_token.json";

    bool partnerConfigured = false;
    if (cfg.accountability.mode == "time_delay") partnerConfigured = true;
    else if (cfg.accountability.mode == "partner_pin") partnerConfigured = !cfg.accountability.partnerPinHashHex.empty();
    else partnerConfigured = (cfg.accountability.partnerLinkStatus == "active" && cfg.accountability.partnerSignPubKeyHex.size() == 128);

    qayd::json::Object d;
    d["appVersion"] = qayd::version::kQaydVersion;
    d["osSummary"] = ReadWindowsBuildSummary();
    d["arch"] = "x64";
    d["serviceRunning"] = true;
    d["guardRunning"] = IsWindowsServiceRunning(kGuardServiceName);
    d["agentRunning"] = IsExeRunning(L"QaydAgent.exe");
    d["dnsProxyRunning"] = g_dnsProxy.IsRunning();
    d["localApiRunning"] = g_httpServer.IsRunning();
    d["extTokenPresent"] = fs::exists(tokJson);
    qayd::json::Array aliveArr;
    for (const auto& b : aliveBrowsers) aliveArr.emplace_back(b);
    d["aliveBrowsers"] = qayd::json::Value(std::move(aliveArr));
    d["extAlive"] = !aliveBrowsers.empty();
    d["extHeartbeatAgeSec"] = (hbAge == UINT64_MAX) ? static_cast<int64_t>(-1) : static_cast<int64_t>(hbAge / 1000ULL);
    d["adultDomainCount"] = static_cast<int64_t>(g_dnsProxy.GetBlockedDomainCount());
    d["protectionEnabled"] = cfg.protectionEnabled;
    d["strictTamperLock"] = cfg.strictTamperLock;
    d["enforceExtensionLock"] = cfg.enforceExtensionLock;
    d["disableIncognito"] = cfg.disableIncognito;
    d["blockNewApps"] = cfg.blockNewApps;
    d["accountabilityMode"] = cfg.accountability.mode;
    d["partnerConfigured"] = partnerConfigured;
    d["partnerLinkStatus"] = cfg.accountability.partnerLinkStatus;
    d["partnerSyncOnline"] = g_partnerSyncPtr ? g_partnerSyncPtr->IsOnline() : false;
    d["supabaseConfigured"] = qayd::supabase_cfg::IsSupabaseConfigured();
    d["recoveryCodeSet"] = !cfg.accountability.recoveryCodeHashHex.empty();
    return d;
}

void ReportServiceState(DWORD state, DWORD exitCode = NO_ERROR, DWORD waitHint = 0) {
    if (!g_statusHandle) return;
    g_serviceStatus.dwCurrentState = state;
    g_serviceStatus.dwWin32ExitCode = exitCode;
    g_serviceStatus.dwWaitHint = waitHint;
    g_serviceStatus.dwControlsAccepted = g_uninstallAuthorized.load()
                                             ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN)
                                             : SERVICE_ACCEPT_SHUTDOWN;
    SetServiceStatus(g_statusHandle, &g_serviceStatus);
}

DWORD WINAPI ServiceCtrlHandlerEx(DWORD ctrl, DWORD, LPVOID, LPVOID) {
    switch (ctrl) {
        case SERVICE_CONTROL_STOP:
            if (!g_uninstallAuthorized.load()) {
                return ERROR_ACCESS_DENIED;
            }
            ReportServiceState(SERVICE_STOP_PENDING, NO_ERROR, 3000);
            if (g_stopEvent) SetEvent(g_stopEvent);
            return NO_ERROR;
        case SERVICE_CONTROL_SHUTDOWN:
            ReportServiceState(SERVICE_STOP_PENDING, NO_ERROR, 3000);
            if (g_stopEvent) SetEvent(g_stopEvent);
            return NO_ERROR;
        case SERVICE_CONTROL_INTERROGATE:
            return NO_ERROR;
        default:
            return ERROR_CALL_NOT_IMPLEMENTED;
    }
}

void RunCoreLoop(bool isService) {
    qayd::updater::UpdateManager::CleanupOldFiles();
    EnsureDataFiles();
    g_accMgr.LoadPendingChallenges();
    g_eventLog.Load();

    g_dnsProxy.SetBlockedCallback([](const std::string& domain) {
        HandleEventAndPartnerAlert("dns", "موقع محظور", domain);
    });
    g_httpServer.SetEventCallback([](const std::string& source, const std::string& reason, const std::string& detail) {
        HandleEventAndPartnerAlert(source, reason, detail);
    });
    g_httpServer.SetHeartbeatCallback([](const std::string& browserKey) {
        if (g_pipeServerPtr) g_pipeServerPtr->OnExtensionHeartbeat(browserKey);
    });

    g_httpServer.SetHeartbeatToken(g_extAuthToken);
    g_accMgr.SetBruteForceCallback([](const std::string& detail) {
        HandleEventAndPartnerAlert("tamper", "محاولات تخمين متكررة لرمز شريك الأمان", detail);
    });

    g_dnsProxy.Start();
    g_httpServer.Start(48721);

    ApplyConfig(GetConfigCopy(), false);

    qayd::partner_sync::PartnerSyncManager partnerSync(
        g_accMgr, g_eventLog, GetConfigCopy, ApplyConfig);
    g_partnerSyncPtr = &partnerSync;

    qayd::ipc::PipeServer pipeServer(
        g_accMgr,
        g_eventLog,
        GetConfigCopy,
        ApplyConfig,
        BuildStatus,
        PrepareAuthorizedUninstall,
        []() -> size_t {
            g_dnsProxy.UpdateConfig(GetConfigCopy(), kAdultListPath);
            return g_dnsProxy.GetBlockedDomainCount();
        },
        HandleEventAndPartnerAlert,
        &g_updater,
        BuildSafeDiagnostics);
    pipeServer.SetPartnerSync(&partnerSync);
    partnerSync.SetApprovedExecutor([&pipeServer](const qayd::accountability::PendingChallenge& ch, std::string& outErr) {
        return pipeServer.ExecuteApprovedRemoteChallenge(ch, outErr);
    });
    g_pipeServerPtr = &pipeServer;
    partnerSync.Start();
    pipeServer.Start();

    // Background blocklist bootstrap: auto-download full ~60k adult hosts list if only starter 22 exist
    std::thread([]() {
        Sleep(8000);
        size_t cur = g_dnsProxy.GetBlockedDomainCount();
        if (cur < 500) {
            auto res = qayd::blocklist::UpdateAdultBlocklist(kAdultListPath);
            if (res.ok) {
                g_dnsProxy.UpdateConfig(GetConfigCopy(), kAdultListPath);
            }
        }
    }).detach();

    // Background update checker: checks once 15s after boot, then every 12 hours (NEVER auto-installs!)
    std::thread([]() {
        Sleep(15000);
        while (!g_uninstallAuthorized.load()) {
            g_updater.CheckForUpdate();
            for (int i = 0; i < 12 * 60 && !g_uninstallAuthorized.load(); ++i) {
                Sleep(60000);
            }
        }
    }).detach();

    if (isService) {
        qayd::acl::ConfigureServiceRecovery(kServiceName);
        qayd::acl::RegisterSafeBootService(kServiceName);
        auto cfg = GetConfigCopy();
        if (cfg.strictTamperLock && !g_uninstallAuthorized.load()) {
            qayd::acl::HardenServiceDacl(kServiceName);
            qayd::acl::HardenServiceRegistryKey(kServiceName);
            qayd::acl::HardenServiceRegistryKey(kGuardServiceName);
            qayd::acl::LockNtfsPath(kDataDir, true);
            if (fs::exists(L"C:\\ProgramData\\Qayd\\pending_unlock.json")) {
                qayd::acl::LockNtfsPath(L"C:\\ProgramData\\Qayd\\pending_unlock.json", false);
            }
            if (fs::exists(kExtTokenPath)) {
                qayd::acl::LockNtfsPath(kExtTokenPath, false);
            }
            if (fs::exists(kInstallDir)) {
                qayd::acl::LockNtfsPath(kInstallDir, true);
            }
        }
    }

    DWORD tickCount = 0;
    while (WaitForSingleObject(g_stopEvent, 1500) == WAIT_TIMEOUT) {
        if (g_uninstallAuthorized.load()) break;

        auto cfg = GetConfigCopy();

        // Auto-expire timed Deep Focus when its duration ends
        if (cfg.focusModeForceEnabled && cfg.focusActiveUntilEpoch > 0) {
            uint64_t nowEp = qayd::accountability::AccountabilityManager::NowEpochSec();
            if (nowEp >= cfg.focusActiveUntilEpoch) {
                cfg.focusModeForceEnabled = false;
                cfg.focusActiveUntilEpoch = 0;
                ApplyConfig(cfg, true);
            }
        }

        if (isService) {
            if (cfg.strictTamperLock) {
                bool killed = qayd::tamper::EnforceAntiTamperProcesses(true);
                if (killed) {
                    HandleEventAndPartnerAlert("tamper", "محاولة إيقاف أو عبث بالخدمة", "تم إحباط الأمر تلقائياً");
                }
            }
            if ((tickCount % 3) == 0) {
                qayd::tamper::EnsureCompanionServiceRunning(kGuardServiceName);
                if (cfg.protectionEnabled && g_dnsProxy.IsRunning()) {
                    qayd::tamper::EnforceLocalDnsOnAdapters(true);
                } else {
                    qayd::tamper::EnforceLocalDnsOnAdapters(false);
                }
            }
            if ((tickCount % 10) == 0) {
                qayd::acl::RegisterSafeBootService(kServiceName);
                if (cfg.strictTamperLock) {
                    qayd::acl::HardenServiceDacl(kServiceName);
                    qayd::acl::HardenServiceRegistryKey(kServiceName);
                    qayd::acl::HardenServiceRegistryKey(kGuardServiceName);
                    qayd::acl::LockNtfsPath(kDataDir, true);
                }
            }
        }
        ++tickCount;
    }

    pipeServer.Stop();
    partnerSync.Stop();
    g_partnerSyncPtr = nullptr;
    g_httpServer.Stop();
    g_dnsProxy.Stop();
}

void WINAPI ServiceMain(DWORD, LPWSTR*) {
    g_statusHandle = RegisterServiceCtrlHandlerExW(kServiceName, ServiceCtrlHandlerEx, nullptr);
    if (!g_statusHandle) return;

    g_serviceStatus.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_serviceStatus.dwServiceSpecificExitCode = 0;
    ReportServiceState(SERVICE_START_PENDING, NO_ERROR, 3000);

    g_stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    ReportServiceState(SERVICE_RUNNING);

    RunCoreLoop(true);

    if (g_stopEvent) CloseHandle(g_stopEvent);
    ReportServiceState(SERVICE_STOPPED);
}

} // namespace

int wmain(int argc, wchar_t* argv[]) {
    if (argc > 1 && wcscmp(argv[1], L"--console") == 0) {
        g_stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        RunCoreLoop(false);
        CloseHandle(g_stopEvent);
        return 0;
    }

    SERVICE_TABLE_ENTRYW table[] = {
        { const_cast<LPWSTR>(kServiceName), ServiceMain },
        { nullptr, nullptr }
    };
    if (!StartServiceCtrlDispatcherW(table)) {
        return 1;
    }
    return 0;
}
