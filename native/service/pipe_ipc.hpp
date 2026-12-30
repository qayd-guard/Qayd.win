#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <sddl.h>

#include "../common/acl_guard.hpp"
#include "../common/config_model.hpp"
#include "../common/config_serializer.hpp"
#include "../common/json_lite.hpp"
#include "../common/supabase_config.hpp"
#include "../common/win_crypto.hpp"
#include "accountability.hpp"
#include "blocklist_updater.hpp"
#include "event_log.hpp"
#include "partner_sync.hpp"
#include "supabase_client.hpp"
#include "update_manager.hpp"

#include <atomic>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

namespace qayd::ipc {

class PipeServer {
public:
    using ConfigGetter = std::function<model::ShieldConfig()>;
    using ConfigUpdater = std::function<void(const model::ShieldConfig&, bool saveToDisk)>;
    using StatusGetter = std::function<json::Object()>;
    using DiagnosticsGetter = std::function<json::Object()>;
    using UninstallPreparer = std::function<bool()>;
    using BlocklistReloader = std::function<size_t()>;
    using EventNotifier = std::function<void(const std::string& source, const std::string& reason, const std::string& detail)>;

    PipeServer(accountability::AccountabilityManager& acc,
               events::EventLog& eventLog,
               ConfigGetter getCfg,
               ConfigUpdater updateCfg,
               StatusGetter getStatus,
               UninstallPreparer prepareUninstall,
               BlocklistReloader reloadBlocklist,
               EventNotifier onEvent = nullptr,
               updater::UpdateManager* updaterMgr = nullptr,
               DiagnosticsGetter getDiagnostics = nullptr)
        : acc_(acc),
          eventLog_(eventLog),
          getCfg_(std::move(getCfg)),
          updateCfg_(std::move(updateCfg)),
          getStatus_(std::move(getStatus)),
          prepareUninstall_(std::move(prepareUninstall)),
          reloadBlocklist_(std::move(reloadBlocklist)),
          onEvent_(std::move(onEvent)),
          updaterMgr_(updaterMgr),
          getDiagnostics_(std::move(getDiagnostics)) {}

    ~PipeServer() { Stop(); }

    bool Start() {
        if (running_.exchange(true)) return true;
        worker_ = std::thread(&PipeServer::ServerLoop, this);
        return true;
    }

    void Stop() {
        if (!running_.exchange(false)) return;
        // Connect briefly to unblock ConnectNamedPipe
        HANDLE hWake = CreateFileW(L"\\\\.\\pipe\\QaydCore", GENERIC_READ | GENERIC_WRITE,
                                   0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (hWake != INVALID_HANDLE_VALUE) CloseHandle(hWake);
        if (worker_.joinable()) worker_.join();
    }

private:
    accountability::AccountabilityManager& acc_;
    events::EventLog& eventLog_;
    ConfigGetter getCfg_;
    ConfigUpdater updateCfg_;
    StatusGetter getStatus_;
    UninstallPreparer prepareUninstall_;
    BlocklistReloader reloadBlocklist_;
    EventNotifier onEvent_;
    updater::UpdateManager* updaterMgr_ = nullptr;
    partner_sync::PartnerSyncManager* partnerSync_ = nullptr;
    DiagnosticsGetter getDiagnostics_;
    std::atomic<bool> running_{ false };
    std::thread worker_;
    std::mutex blockedNewMu_;
    std::mutex extGraceMu_;
    std::atomic<uint64_t> extReinstallUntilEpoch_{ 0 };
    uint64_t extReinstallWindowStartEpoch_ = 0;
    uint64_t extReinstallCooldownUntilEpoch_ = 0;
    int extReinstallAttempts_ = 0;
    std::string extReinstallTargetBrowser_;
    std::mutex modeSwitchMu_;
    uint64_t modeSwitchUnlockUntilEpoch_ = 0;
    std::string unlockedTargetMode_;
    std::mutex inFlightReqMu_;
    std::unordered_set<std::string> inFlightReqKeys_;

    static constexpr wchar_t kBlockedNewAppsPath[] = L"C:\\ProgramData\\Qayd\\blocked_new_apps.json";

    json::Array LoadBlockedNewAppsLocked() {
        std::ifstream ifs(kBlockedNewAppsPath, std::ios::binary);
        if (!ifs.is_open()) return {};
        std::ostringstream oss;
        oss << ifs.rdbuf();
        json::Value doc;
        if (!json::Parse(oss.str(), doc) || !doc.IsArray()) return {};
        return doc.AsArray();
    }

    void SaveBlockedNewAppsLocked(const json::Array& arr) {
        std::ofstream ofs(kBlockedNewAppsPath, std::ios::binary | std::ios::trunc);
        if (ofs.is_open()) {
            ofs << json::Dump(json::Value(arr), 2);
        }
    }

public:
    bool IsExtReinstallGraceActive() const {
        uint64_t until = extReinstallUntilEpoch_.load();
        return until > 0 && accountability::AccountabilityManager::NowEpochSec() < until;
    }
    uint64_t GetExtReinstallUntilEpoch() const {
        return extReinstallUntilEpoch_.load();
    }
    std::string GetUnlockedTargetMode(uint64_t& outRemainingSec) {
        outRemainingSec = 0;
        std::lock_guard lk(modeSwitchMu_);
        if (unlockedTargetMode_.empty() || modeSwitchUnlockUntilEpoch_ == 0) return "";
        uint64_t nowEp = accountability::AccountabilityManager::NowEpochSec();
        if (nowEp >= modeSwitchUnlockUntilEpoch_) {
            unlockedTargetMode_.clear();
            modeSwitchUnlockUntilEpoch_ = 0;
            return "";
        }
        outRemainingSec = modeSwitchUnlockUntilEpoch_ - nowEp;
        return unlockedTargetMode_;
    }

    bool IsModeSwitchUnlockedFor(const std::string& mode) {
        uint64_t rem = 0;
        std::string unlocked = GetUnlockedTargetMode(rem);
        return !unlocked.empty() && unlocked == mode && rem > 0;
    }

    void ClearModeSwitchUnlock() {
        std::lock_guard lk(modeSwitchMu_);
        unlockedTargetMode_.clear();
        modeSwitchUnlockUntilEpoch_ = 0;
    }

    void SetPartnerSync(partner_sync::PartnerSyncManager* ps) { partnerSync_ = ps; }

    static bool IsValidSelectableAccountabilityMode(const std::string& m) {
        return m == "mobile_app" || m == "partner_pin" || m == "time_delay";
    }

    // Reused by PartnerSyncManager when a valid ECDSA P-256 signed "approved" decision arrives!
    bool ExecuteApprovedRemoteChallenge(const accountability::PendingChallenge& ch, std::string& outErr) {
        auto cfg = getCfg_();
        json::Value payload;
        if (!ch.targetJson.empty()) json::Parse(ch.targetJson, payload);

        if (ch.action == "SWITCH_ACCOUNTABILITY_MODE") {
            std::string targetMode = payload.Get("targetMode").AsString();
            if (!IsValidSelectableAccountabilityMode(targetMode)) {
                outErr = "طريقة أمان غير صالحة.";
                return false;
            }
            uint64_t nowEp = accountability::AccountabilityManager::NowEpochSec();
            std::lock_guard lk(modeSwitchMu_);
            unlockedTargetMode_ = targetMode;
            modeSwitchUnlockUntilEpoch_ = nowEp + 600ULL;
            return true;
        }

        bool isUninstall = false;
        if (!ApplyScopedLoosenMutation(cfg, ch.action, payload, isUninstall, outErr)) {
            return false;
        }
        if (!isUninstall) {
            if (ch.action == "CHANGE_ACCOUNTABILITY" || ch.action == "UNLINK_PARTNER") {
                ClearModeSwitchUnlock();
            }
            updateCfg_(cfg, true);
        }
        return true;
    }

    std::string GetExtReinstallTargetBrowser() {
        std::lock_guard lk(extGraceMu_);
        return extReinstallTargetBrowser_;
    }
    // Called whenever a valid authenticated heartbeat arrives from a browser extension.
    // Clears an active reinstall grace window once the target browser actually reconnects.
    void OnExtensionHeartbeat(const std::string& browserKey) {
        std::lock_guard lk(extGraceMu_);
        uint64_t until = extReinstallUntilEpoch_.load();
        if (until == 0) return;
        bool matchesTarget = extReinstallTargetBrowser_.empty() ||
                             extReinstallTargetBrowser_ == "auto" ||
                             extReinstallTargetBrowser_ == browserKey;
        if (matchesTarget) {
            extReinstallUntilEpoch_.store(0);
            extReinstallAttempts_ = 0;
            extReinstallWindowStartEpoch_ = 0;
            extReinstallCooldownUntilEpoch_ = 0;
            extReinstallTargetBrowser_.clear();
        }
    }

private:

    static json::Value MaskConfigForUi(const model::ShieldConfig& cfg) {
        model::ShieldConfig masked = cfg;
        if (!masked.accountability.deviceTokenEncB64.empty()) {
            masked.accountability.deviceTokenEncB64 = "__LOCKED__";
        }
        if (!masked.accountability.partnerSecretEncB64.empty()) {
            masked.accountability.partnerSecretEncB64 = "__LOCKED__";
        }
        if (!masked.accountability.partnerPinHashHex.empty()) {
            masked.accountability.partnerPinHashHex = "__SET__";
            masked.accountability.partnerPinSaltHex = "";
        }
        if (!masked.accountability.recoveryCodeHashHex.empty()) {
            masked.accountability.recoveryCodeHashHex = "__SET__";
            masked.accountability.recoveryCodeSaltHex = "";
        }
        return config::SerializeConfig(masked);
    }

    static std::string NormalizeEmail(std::string s) {
        while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n')) s.erase(s.begin());
        while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) s.pop_back();
        return model::ToLowerAscii(std::move(s));
    }

    static bool IsActiveMobilePartnerLink(const model::ShieldConfig& curCfg) {
        return model::IsActiveMobilePartnerLink(curCfg);
    }

    static bool IsStrictAccountabilityConfigured(const model::ShieldConfig& curCfg) {
        return model::IsStrictAccountabilityConfigured(curCfg);
    }

    static bool IsAccountLockedByPartner(const model::ShieldConfig& curCfg) {
        return model::IsAccountLockedByPartner(curCfg);
    }

    static bool IsOnlyTighteningChange(const model::ShieldConfig& oldCfg, const model::ShieldConfig& newCfg) {
        auto isSuperset = [](const std::vector<std::string>& oldVec, const std::vector<std::string>& newVec) {
            for (const auto& item : oldVec) {
                if (std::find(newVec.begin(), newVec.end(), item) == newVec.end()) return false;
            }
            return true;
        };
        if (oldCfg.protectionEnabled && !newCfg.protectionEnabled) return false;
        if (oldCfg.strictTamperLock && !newCfg.strictTamperLock) return false;
        if (oldCfg.blockAdultSites && !newCfg.blockAdultSites) return false;
        if (oldCfg.enforceSafeSearch && !newCfg.enforceSafeSearch) return false;
        if (oldCfg.enforceYouTubeSafeSearch && !newCfg.enforceYouTubeSafeSearch) return false;
        if (oldCfg.blockDoH && !newCfg.blockDoH) return false;
        if (oldCfg.blockUnsupportedBrowsers && !newCfg.blockUnsupportedBrowsers) return false;
        if (oldCfg.blockNewApps && !newCfg.blockNewApps) return false;
        if (oldCfg.blockVirtualMachines && !newCfg.blockVirtualMachines) return false;
        if (oldCfg.blockVpnApps && !newCfg.blockVpnApps) return false;
        if (oldCfg.enforceExtensionLock && !newCfg.enforceExtensionLock) return false;
        if (oldCfg.disableIncognito && !newCfg.disableIncognito) return false;
        if (oldCfg.blockYouTubeShorts && !newCfg.blockYouTubeShorts) return false;
        if (oldCfg.blockInstagramReels && !newCfg.blockInstagramReels) return false;
        if (oldCfg.blockTikTok && !newCfg.blockTikTok) return false;
        if (oldCfg.blockImageVideoSearch && !newCfg.blockImageVideoSearch) return false;
        if (oldCfg.blockWhatsAppChannels && !newCfg.blockWhatsAppChannels) return false;
        if (oldCfg.blockTelegramSearch && !newCfg.blockTelegramSearch) return false;
        if (oldCfg.notifyPartnerOnTamper && !newCfg.notifyPartnerOnTamper) return false;
        // NOTE: showBlockScreen & motivationalMessage are ALWAYS freely changeable without partner approval!
        if (!isSuperset(oldCfg.blockedDomains, newCfg.blockedDomains)) return false;
        if (!isSuperset(oldCfg.blockedApps, newCfg.blockedApps)) return false;
        if (!isSuperset(oldCfg.globalKeywords, newCfg.globalKeywords)) return false;
        // Adding an allowed browser loosens protection; removing one tightens!
        if (!isSuperset(newCfg.allowedBrowsers, oldCfg.allowedBrowsers)) return false;
        // Adding exceptions loosens protection; removing exceptions tightens!
        if (newCfg.domainExceptions.size() > oldCfg.domainExceptions.size()) return false;
        if (newCfg.appExceptions.size() > oldCfg.appExceptions.size()) return false;
        if (oldCfg.accountability.mode != newCfg.accountability.mode ||
            oldCfg.accountability.partnerAccountEmail != newCfg.accountability.partnerAccountEmail ||
            oldCfg.accountability.partnerLinkId != newCfg.accountability.partnerLinkId ||
            oldCfg.accountability.timeDelayMinutes != newCfg.accountability.timeDelayMinutes) {
            return false;
        }
        return true;
    }

    static bool SetBoolField(model::ShieldConfig& cfg, const std::string& field, bool val) {
        if (field == "protectionEnabled") { cfg.protectionEnabled = val; return true; }
        if (field == "strictTamperLock") { cfg.strictTamperLock = val; return true; }
        if (field == "blockAdultSites") { cfg.blockAdultSites = val; return true; }
        if (field == "enforceSafeSearch") { cfg.enforceSafeSearch = val; return true; }
        if (field == "enforceYouTubeSafeSearch") { cfg.enforceYouTubeSafeSearch = val; return true; }
        if (field == "blockDoH") { cfg.blockDoH = val; return true; }
        if (field == "blockUnsupportedBrowsers") { cfg.blockUnsupportedBrowsers = val; return true; }
        if (field == "enforceExtensionLock") { cfg.enforceExtensionLock = val; return true; }
        if (field == "disableIncognito") { cfg.disableIncognito = val; return true; }
        if (field == "focusModeForceEnabled") {
            cfg.focusModeForceEnabled = val;
            if (val) {
                int mins = cfg.focusDefaultMinutes;
                if (mins < 1) mins = 60;
                if (mins > 1440) mins = 1440;
                uint64_t nowEp = accountability::AccountabilityManager::NowEpochSec();
                cfg.focusActiveUntilEpoch = nowEp + static_cast<uint64_t>(mins) * 60ULL;
                cfg.focusUndoUntilEpoch = nowEp + 15ULL; // 15-second accidental-click undo window
            } else {
                cfg.focusActiveUntilEpoch = 0;
                cfg.focusUndoUntilEpoch = 0;
            }
            return true;
        }
        if (field == "blockNewApps") { cfg.blockNewApps = val; return true; }
        if (field == "blockVirtualMachines") { cfg.blockVirtualMachines = val; return true; }
        if (field == "blockVpnApps") { cfg.blockVpnApps = val; return true; }
        if (field == "blockYouTubeShorts") { cfg.blockYouTubeShorts = val; return true; }
        if (field == "blockInstagramReels") { cfg.blockInstagramReels = val; return true; }
        if (field == "blockTikTok") { cfg.blockTikTok = val; return true; }
        if (field == "blockImageVideoSearch") { cfg.blockImageVideoSearch = val; return true; }
        if (field == "blockWhatsAppChannels") { cfg.blockWhatsAppChannels = val; return true; }
        if (field == "blockTelegramSearch") { cfg.blockTelegramSearch = val; return true; }
        if (field == "notifyPartnerOnTamper") { cfg.notifyPartnerOnTamper = val; return true; }
        if (field == "showBlockScreen") { cfg.showBlockScreen = val; return true; }
        return false;
    }

    static bool RemoveStringItem(std::vector<std::string>& vec, const std::string& val) {
        auto it = std::find(vec.begin(), vec.end(), val);
        if (it == vec.end()) return false;
        vec.erase(it);
        return true;
    }

    static bool ApplyTightenMutation(model::ShieldConfig& cfg,
                                     const std::string& op,
                                     const json::Value& payload,
                                     std::string& outErr) {
        if (op == "ADD_KEYWORD") {
            std::string v = model::TrimUtf8(payload.Get("value").AsString());
            if (v.empty()) { outErr = "Empty keyword"; return false; }
            if (std::find(cfg.globalKeywords.begin(), cfg.globalKeywords.end(), v) == cfg.globalKeywords.end()) {
                cfg.globalKeywords.push_back(v);
            }
            return true;
        }
        if (op == "ADD_DOMAIN") {
            std::string v = model::NormalizeHost(payload.Get("value").AsString());
            if (v.empty()) { outErr = "Empty domain"; return false; }
            if (supabase_cfg::IsProtectedCloudHost(v)) {
                outErr = "لا يمكن حظر نطاق خدمة موافقات قَيد.";
                return false;
            }
            if (std::find(cfg.blockedDomains.begin(), cfg.blockedDomains.end(), v) == cfg.blockedDomains.end()) {
                cfg.blockedDomains.push_back(v);
            }
            return true;
        }
        if (op == "ADD_APP") {
            std::string v = payload.Get("value").AsString();
            if (v.empty()) { outErr = "Empty app"; return false; }
            if (std::find(cfg.blockedApps.begin(), cfg.blockedApps.end(), v) == cfg.blockedApps.end()) {
                cfg.blockedApps.push_back(v);
            }
            return true;
        }
        if (op == "REMOVE_ALLOWED_BROWSER") {
            RemoveStringItem(cfg.allowedBrowsers, payload.Get("value").AsString());
            return true;
        }
        if (op == "REMOVE_DOMAIN_EXCEPTION") {
            std::string d = payload.Get("domain").AsString();
            cfg.domainExceptions.erase(
                std::remove_if(cfg.domainExceptions.begin(), cfg.domainExceptions.end(),
                               [&](const auto& ex) { return ex.domain == d; }),
                cfg.domainExceptions.end());
            return true;
        }
        if (op == "REMOVE_APP_EXCEPTION") {
            std::string p = payload.Get("processName").AsString();
            cfg.appExceptions.erase(
                std::remove_if(cfg.appExceptions.begin(), cfg.appExceptions.end(),
                               [&](const auto& ex) { return ex.processName == p; }),
                cfg.appExceptions.end());
            return true;
        }
        if (op == "SET_BOOL_TRUE") {
            std::string field = payload.Get("field").AsString();
            if (field == "focusModeForceEnabled" && payload.Get("durationMinutes").IsInt()) {
                int mins = static_cast<int>(payload.Get("durationMinutes").AsInt(60));
                if (mins >= 1 && mins <= 1440) cfg.focusDefaultMinutes = mins;
            }
            if (!SetBoolField(cfg, field, true)) { outErr = "Unknown setting field"; return false; }
            return true;
        }
        if (op == "ADD_APPROVED_APPS") {
            // SECURITY FIX: Baseline snapshot is ONLY allowed while blockNewApps is OFF!
            // Once blockNewApps is active, approving ANY new app requires partner approval (APPROVE_NEW_APP).
            if (cfg.blockNewApps) {
                outErr = "لا يمكن إضافة برامج مسموحة بعد تفعيل حظر البرامج الجديدة — اطلب موافقة الشريك.";
                return false;
            }
            for (const auto& item : payload.Get("apps").AsArray()) {
                if (item.IsString() && !item.AsString().empty()) {
                    std::string lower = model::ToLowerAscii(item.AsString());
                    if (std::find(cfg.approvedApps.begin(), cfg.approvedApps.end(), lower) == cfg.approvedApps.end()) {
                        cfg.approvedApps.push_back(std::move(lower));
                    }
                }
            }
            return true;
        }
        if (op == "ADD_FOCUS") {
            model::FocusSchedule f;
            f.name = payload.Get("name").AsString("Focus");
            f.enabled = true;
            f.daysMask = static_cast<uint8_t>(payload.Get("daysMask").AsInt(127));
            f.startMinutes = static_cast<int>(payload.Get("startMinutes").AsInt(22 * 60 + 30));
            f.endMinutes = static_cast<int>(payload.Get("endMinutes").AsInt(6 * 60));
            for (const auto& w : payload.Get("whitelistedApps").AsArray()) {
                if (w.IsString() && !w.AsString().empty()) f.whitelistedApps.push_back(w.AsString());
            }
            cfg.focusSchedules.push_back(std::move(f));
            return true;
        }
        if (op == "ENABLE_FOCUS") {
            int idx = static_cast<int>(payload.Get("index").AsInt(-1));
            if (idx < 0 || idx >= static_cast<int>(cfg.focusSchedules.size())) { outErr = "Invalid schedule"; return false; }
            cfg.focusSchedules[idx].enabled = true;
            return true;
        }
        if (op == "REMOVE_DISABLED_FOCUS") {
            int idx = static_cast<int>(payload.Get("index").AsInt(-1));
            if (idx < 0 || idx >= static_cast<int>(cfg.focusSchedules.size())) { outErr = "Invalid schedule"; return false; }
            if (cfg.focusSchedules[idx].enabled) {
                outErr = "لا يمكن حذف جدول تركيز مفعّل بدون موافقة شريك الأمان.";
                return false;
            }
            cfg.focusSchedules.erase(cfg.focusSchedules.begin() + idx);
            return true;
        }
        outErr = "Unknown tighten op";
        return false;
    }

    bool ApplyScopedLoosenMutation(model::ShieldConfig& cfg,
                                   const std::string& actionType,
                                   const json::Value& payload,
                                   bool& outUninstall,
                                   std::string& outErr) {
        outUninstall = false;
        if (actionType == "UNINSTALL") {
            outUninstall = true;
            return prepareUninstall_();
        }
        if (actionType == "DISABLE_SETTING") {
            std::string field = payload.Get("field").AsString();
            if (!SetBoolField(cfg, field, false)) { outErr = "Unknown setting field"; return false; }
            return true;
        }
        if (actionType == "REMOVE_KEYWORD") {
            RemoveStringItem(cfg.globalKeywords, payload.Get("value").AsString());
            return true;
        }
        if (actionType == "REMOVE_DOMAIN") {
            RemoveStringItem(cfg.blockedDomains, payload.Get("value").AsString());
            return true;
        }
        if (actionType == "REMOVE_APP") {
            RemoveStringItem(cfg.blockedApps, payload.Get("value").AsString());
            return true;
        }
        if (actionType == "APPROVE_NEW_APP") {
            std::string exeLower = model::ToLowerAscii(payload.Get("exe").AsString());
            if (exeLower.empty()) { outErr = "Empty exe name"; return false; }
            if (std::find(cfg.approvedApps.begin(), cfg.approvedApps.end(), exeLower) == cfg.approvedApps.end()) {
                cfg.approvedApps.push_back(exeLower);
            }
            std::lock_guard lk(blockedNewMu_);
            auto arr = LoadBlockedNewAppsLocked();
            json::Array filtered;
            for (const auto& item : arr) {
                if (model::ToLowerAscii(item.Get("exe").AsString()) != exeLower) filtered.push_back(item);
            }
            SaveBlockedNewAppsLocked(filtered);
            return true;
        }
        if (actionType == "ADD_ALLOWED_BROWSER") {
            std::string v = model::ToLowerAscii(model::TrimUtf8(payload.Get("value").AsString()));
            if (v.empty()) { outErr = "Empty browser"; return false; }
            if (v == "yandex.exe" || v == "browser.exe") {
                outErr = "تم استبعاد متصفح Yandex نهائياً من المتصفحات المسموح بها.";
                return false;
            }
            if (std::find(cfg.allowedBrowsers.begin(), cfg.allowedBrowsers.end(), v) == cfg.allowedBrowsers.end()) {
                cfg.allowedBrowsers.push_back(v);
            }
            return true;
        }
        if (actionType == "ADD_DOMAIN_EXCEPTION") {
            model::DomainKeywordException ex;
            ex.domain = payload.Get("domain").AsString();
            if (ex.domain.empty()) { outErr = "Empty domain"; return false; }
            ex.mode = (payload.Get("mode").AsString() == "exempt_all_keywords")
                          ? model::ExceptionMode::ExemptAllKeywords
                          : model::ExceptionMode::ExemptSpecificKeywords;
            for (const auto& kw : payload.Get("keywords").AsArray()) {
                if (kw.IsString() && !kw.AsString().empty()) ex.keywords.push_back(kw.AsString());
            }
            cfg.domainExceptions.push_back(std::move(ex));
            return true;
        }
        if (actionType == "ADD_APP_EXCEPTION") {
            model::AppKeywordException ex;
            ex.processName = payload.Get("processName").AsString();
            if (ex.processName.empty()) { outErr = "Empty process name"; return false; }
            ex.mode = (payload.Get("mode").AsString() == "exempt_all_keywords")
                          ? model::ExceptionMode::ExemptAllKeywords
                          : model::ExceptionMode::ExemptSpecificKeywords;
            for (const auto& kw : payload.Get("keywords").AsArray()) {
                if (kw.IsString() && !kw.AsString().empty()) ex.keywords.push_back(kw.AsString());
            }
            cfg.appExceptions.push_back(std::move(ex));
            return true;
        }
        if (actionType == "DISABLE_FOCUS") {
            int idx = static_cast<int>(payload.Get("index").AsInt(-1));
            if (idx < 0 || idx >= static_cast<int>(cfg.focusSchedules.size())) { outErr = "Invalid schedule"; return false; }
            cfg.focusSchedules[idx].enabled = false;
            return true;
        }
        if (actionType == "REMOVE_FOCUS") {
            int idx = static_cast<int>(payload.Get("index").AsInt(-1));
            if (idx < 0 || idx >= static_cast<int>(cfg.focusSchedules.size())) { outErr = "Invalid schedule"; return false; }
            cfg.focusSchedules.erase(cfg.focusSchedules.begin() + idx);
            return true;
        }
        if (actionType == "UNLINK_PARTNER") {
            if (partnerSync_) partnerSync_->UnlinkRemoteAsync();
            cfg.accountability.partnerLinkId.clear();
            cfg.accountability.partnerLinkStatus = "none";
            cfg.accountability.partnerAccountEmail.clear();
            cfg.accountability.partnerName.clear();
            cfg.accountability.partnerSignPubKeyHex.clear();
            cfg.accountability.partnerKeyId.clear();
            cfg.accountability.recoveryCodeSaltHex.clear();
            cfg.accountability.recoveryCodeHashHex.clear();
            return true;
        }
        if (actionType == "CHANGE_ACCOUNTABILITY") {
            std::string newMode = payload.Get("mode").AsString(cfg.accountability.mode);
            if (!IsValidSelectableAccountabilityMode(newMode)) {
                outErr = "طريقة أمان غير صالحة.";
                return false;
            }
            cfg.accountability.mode = newMode;
            if (payload.Get("partnerName").IsString()) cfg.accountability.partnerName = payload.Get("partnerName").AsString();
            if (payload.Get("timeDelayMinutes").IsInt()) cfg.accountability.timeDelayMinutes = static_cast<int>(payload.Get("timeDelayMinutes").AsInt(1440));
            std::string newPin = payload.Get("partnerPinPlain").AsString();
            if (!newPin.empty()) {
                std::string saltHex = crypto::ToHex(crypto::RandomBytes(16));
                cfg.accountability.partnerPinSaltHex = saltHex;
                cfg.accountability.partnerPinHashHex = accountability::AccountabilityManager::HashPartnerPin(saltHex, newPin);
            }
            return true;
        }
        outErr = "Unknown action type";
        return false;
    }

    std::string ProcessRequest(const std::string& reqStr) {
        json::Value req;
        if (!json::Parse(reqStr, req) || !req.IsObject()) {
            return "{\"ok\":false,\"error\":\"Invalid JSON request\"}";
        }
        std::string cmd = req.Get("cmd").AsString();
        std::string token = req.Get("sessionToken").AsString();

        if (cmd == "GET_STATUS") {
            json::Object resp = getStatus_();
            resp["ok"] = true;
            return json::Dump(json::Value(std::move(resp)), 0);
        }

        // Privacy-first local-only diagnostics (STRICTLY zero emails, passwords, tokens, keywords, domains, or usernames!)
        if (cmd == "GET_DIAGNOSTICS") {
            json::Object diag = getDiagnostics_ ? getDiagnostics_() : json::Object{};
            diag["pendingRequestCount"] = static_cast<int64_t>(acc_.GetPendingList().size());
            json::Object resp;
            resp["ok"] = true;
            resp["diagnostics"] = json::Value(std::move(diag));
            return json::Dump(json::Value(std::move(resp)), 0);
        }

        if (cmd == "GET_CONFIG") {
            auto cfg = getCfg_();
            json::Object resp;
            resp["ok"] = true;
            resp["config"] = MaskConfigForUi(cfg);
            return json::Dump(json::Value(std::move(resp)), 0);
        }

        if (cmd == "REQUEST_UNLOCK") {
            auto cfg = getCfg_();
            std::string action = req.Get("action").AsString("UNLOCK_SETTINGS");
            std::string detail = req.Get("detail").AsString();
            auto res = acc_.CreateChallenge(cfg, action, detail);
            json::Object resp;
            resp["ok"] = res.ok;
            resp["requestId"] = res.requestId;
            resp["delaySeconds"] = static_cast<int64_t>(res.readyDelaySeconds);
            resp["message"] = res.message;
            return json::Dump(json::Value(std::move(resp)), 0);
        }

        if (cmd == "VERIFY_UNLOCK") {
            auto cfg = getCfg_();
            std::string requestId = req.Get("requestId").AsString();
            std::string code = req.Get("code").AsString();
            std::string outSess, outErr;
            bool ok = acc_.VerifyChallengeAndIssueSession(cfg.accountability, requestId, code, outSess, outErr);
            json::Object resp;
            resp["ok"] = ok;
            if (ok) resp["sessionToken"] = outSess;
            else resp["error"] = outErr;
            return json::Dump(json::Value(std::move(resp)), 0);
        }

        if (cmd == "GET_PENDING") {
            json::Object resp;
            resp["ok"] = true;
            resp["pending"] = json::Value(acc_.GetPendingList());
            return json::Dump(json::Value(std::move(resp)), 0);
        }

        // Always free UX preferences — NO partner approval required in either direction!
        if (cmd == "SET_UX_PREF") {
            auto cfg = getCfg_();
            if (req.Get("showBlockScreen").IsBool()) {
                cfg.showBlockScreen = req.Get("showBlockScreen").AsBool(true);
            }
            if (req.Get("motivationalMessage").IsString()) {
                cfg.motivationalMessage = req.Get("motivationalMessage").AsString();
            }
            updateCfg_(cfg, true);
            json::Object resp;
            resp["ok"] = true;
            resp["config"] = MaskConfigForUi(cfg);
            return json::Dump(json::Value(std::move(resp)), 0);
        }

        // Freely change Deep Focus default duration when Deep Focus is currently OFF
        if (cmd == "SET_FOCUS_DURATION") {
            auto cfg = getCfg_();
            uint64_t nowEp = accountability::AccountabilityManager::NowEpochSec();
            if (cfg.focusModeForceEnabled && cfg.focusActiveUntilEpoch > 0 && nowEp >= cfg.focusActiveUntilEpoch) {
                cfg.focusModeForceEnabled = false;
                cfg.focusActiveUntilEpoch = 0;
            }
            if (cfg.focusModeForceEnabled) {
                return "{\"ok\":false,\"error\":\"لا يمكن تغيير مدة التركيز العميق أثناء تفعيله — يتطلب ذلك إذن شريك الأمان\"}";
            }
            int mins = static_cast<int>(req.Get("minutes").AsInt(60));
            if (mins < 1) mins = 1;
            if (mins > 1440) mins = 1440;
            cfg.focusDefaultMinutes = mins;
            updateCfg_(cfg, true);
            json::Object resp;
            resp["ok"] = true;
            resp["config"] = MaskConfigForUi(cfg);
            return json::Dump(json::Value(std::move(resp)), 0);
        }

        // 15-second server-enforced accidental-click Undo for Deep Focus
        if (cmd == "UNDO_DEEP_FOCUS") {
            auto cfg = getCfg_();
            uint64_t nowEp = accountability::AccountabilityManager::NowEpochSec();
            if (!cfg.focusModeForceEnabled) {
                json::Object resp;
                resp["ok"] = true;
                resp["config"] = MaskConfigForUi(cfg);
                return json::Dump(json::Value(std::move(resp)), 0);
            }
            if (cfg.focusUndoUntilEpoch == 0 || nowEp > cfg.focusUndoUntilEpoch) {
                return "{\"ok\":false,\"error\":\"انتهت مهلة التراجع (15 ثانية) — يتطلب الإيقاف الآن موافقة شريك الأمان.\"}";
            }
            cfg.focusModeForceEnabled = false;
            cfg.focusActiveUntilEpoch = 0;
            cfg.focusUndoUntilEpoch = 0;
            updateCfg_(cfg, true);
            json::Object resp;
            resp["ok"] = true;
            resp["config"] = MaskConfigForUi(cfg);
            return json::Dump(json::Value(std::move(resp)), 0);
        }

        // Generates a single-use offline Recovery Code and uploads it encrypted to the partner's Qayd Mobile App ONLY
        if (cmd == "REGENERATE_RECOVERY_CODE") {
            auto cfg = getCfg_();
            if (cfg.accountability.partnerLinkStatus != "active" || !partnerSync_) {
                return "{\"ok\":false,\"error\":\"يجب قبول شريك الأمان للربط في تطبيق قَيد أولاً.\"}";
            }
            model::AccountabilityConfig tempAcc = cfg.accountability;
            std::string formatted = accountability::AccountabilityManager::AssignNewRecoveryCode(tempAcc);
            std::string err;
            bool ok = partnerSync_->UploadRecoveryCode(cfg, formatted, err);
            SecureZeroMemory(formatted.data(), formatted.size());
            if (!ok) {
                json::Object resp;
                resp["ok"] = false;
                resp["error"] = err;
                return json::Dump(json::Value(std::move(resp)), 0);
            }
            cfg.accountability.recoveryCodeSaltHex = tempAcc.recoveryCodeSaltHex;
            cfg.accountability.recoveryCodeHashHex = tempAcc.recoveryCodeHashHex;
            updateCfg_(cfg, true);
            json::Object resp;
            resp["ok"] = true;
            resp["config"] = MaskConfigForUi(cfg);
            return json::Dump(json::Value(std::move(resp)), 0);
        }

        if (cmd == "POLL_DECISION_EVENTS") {
            json::Object resp;
            resp["ok"] = true;
            resp["events"] = json::Value(acc_.DrainDecisionEvents());
            return json::Dump(json::Value(std::move(resp)), 0);
        }

        if (cmd == "CHECK_PARTNER_SYNC") {
            if (partnerSync_) partnerSync_->PerformSyncOnce();
            json::Object resp;
            resp["ok"] = true;
            resp["online"] = partnerSync_ ? partnerSync_->IsOnline() : false;
            resp["config"] = MaskConfigForUi(getCfg_());
            resp["pending"] = json::Value(acc_.GetPendingList());
            resp["events"] = json::Value(acc_.DrainDecisionEvents());
            return json::Dump(json::Value(std::move(resp)), 0);
        }

        if (cmd == "AUTH_SIGNUP" || cmd == "AUTH_LOGIN") {
            auto cfg = getCfg_();
            if (!partnerSync_) return "{\"ok\":false,\"error\":\"خدمة المزامنة غير متاحة.\"}";
            std::string email = NormalizeEmail(req.Get("email").AsString());
            std::string password = req.Get("password").AsString();
            std::string displayName = req.Get("displayName").AsString();
            if (email.find('@') == std::string::npos || password.size() < 6) {
                SecureZeroMemory(password.data(), password.size());
                return "{\"ok\":false,\"error\":\"أدخل بريداً صحيحاً وكلمة مرور من 6 خانات على الأقل.\"}";
            }
            if (cfg.accountability.partnerLinkStatus == "active" ||
                (IsStrictAccountabilityConfigured(cfg) && cfg.accountability.mode == "mobile_app" &&
                 !IsModeSwitchUnlockedFor("mobile_app"))) {
                SecureZeroMemory(password.data(), password.size());
                return "{\"ok\":false,\"error\":\"لا يمكن تغيير الحساب أثناء ارتباط هذا الجهاز بشريك الأمان — اطلب فك الارتباط أولاً.\"}";
            }
            auto authRes = (cmd == "AUTH_SIGNUP")
                               ? cloud::AuthSignUp(email, password, displayName)
                               : cloud::AuthSignIn(email, password);
            SecureZeroMemory(password.data(), password.size());
            if (!authRes.ok) {
                json::Object resp;
                resp["ok"] = false;
                resp["error"] = authRes.error;
                return json::Dump(json::Value(std::move(resp)), 0);
            }
            if (authRes.emailConfirmationRequired) {
                json::Object resp;
                resp["ok"] = true;
                resp["emailConfirmationRequired"] = true;
                resp["message"] = "تم إنشاء الحساب — أكّد بريدك الإلكتروني من الرسالة الواردة ثم سجّل الدخول.";
                return json::Dump(json::Value(std::move(resp)), 0);
            }
            std::string regErr;
            bool regOk = partnerSync_->RegisterDeviceWithAuth(authRes.accessToken, authRes.email, cfg, regErr);
            SecureZeroMemory(authRes.accessToken.data(), authRes.accessToken.size());
            if (!regOk) {
                json::Object resp;
                resp["ok"] = false;
                resp["error"] = regErr;
                return json::Dump(json::Value(std::move(resp)), 0);
            }
            updateCfg_(cfg, true);
            partnerSync_->WakeNow();
            json::Object resp;
            resp["ok"] = true;
            resp["config"] = MaskConfigForUi(cfg);
            return json::Dump(json::Value(std::move(resp)), 0);
        }

        if (cmd == "AUTH_LOGOUT") {
            auto cfg = getCfg_();
            if (IsAccountLockedByPartner(cfg)) {
                return "{\"ok\":false,\"error\":\"لا يمكن تسجيل الخروج أثناء ارتباط هذا الجهاز بشريك الأمان — اطلب فك الارتباط أولاً أو استخدم رمز الطوارئ.\"}";
            }
            if (cfg.accountability.partnerLinkStatus == "pending" && partnerSync_) {
                std::string dummyErr;
                partnerSync_->CancelPendingInvite(cfg, dummyErr);
            }
            cfg.accountability.ownerAccountEmail.clear();
            cfg.accountability.deviceTokenEncB64.clear();
            cfg.accountability.supabaseDeviceUuid.clear();
            cfg.accountability.partnerLinkId.clear();
            cfg.accountability.partnerLinkStatus = "none";
            cfg.accountability.partnerAccountEmail.clear();
            cfg.accountability.partnerSignPubKeyHex.clear();
            cfg.accountability.partnerKeyId.clear();
            updateCfg_(cfg, true);
            json::Object resp;
            resp["ok"] = true;
            resp["config"] = MaskConfigForUi(cfg);
            return json::Dump(json::Value(std::move(resp)), 0);
        }

        if (cmd == "SEND_PARTNER_INVITE") {
            auto cfg = getCfg_();
            if (!partnerSync_) return "{\"ok\":false,\"error\":\"خدمة المزامنة غير متاحة.\"}";
            if (cfg.accountability.partnerLinkStatus == "active") {
                return "{\"ok\":false,\"error\":\"هذا الجهاز مرتبط بشريك أمان نشط بالفعل — اطلب فك الارتباط أولاً.\"}";
            }
            bool lockedOther = IsStrictAccountabilityConfigured(cfg) && !IsModeSwitchUnlockedFor("mobile_app");
            if (lockedOther) {
                return "{\"ok\":false,\"error\":\"القفل مفعّل حالياً — اطلب فك الارتباط أو التبديل من شريك الأمان الحالي أولاً.\"}";
            }
            std::string pEmail = NormalizeEmail(req.Get("partnerEmail").AsString());
            std::string pName = req.Get("partnerName").AsString();
            std::string err;
            bool partnerAccountExists = true;
            std::string warning;
            if (!partnerSync_->SendPartnerInvite(pEmail, pName, cfg, err, &partnerAccountExists, &warning)) {
                json::Object resp;
                resp["ok"] = false;
                resp["error"] = err;
                return json::Dump(json::Value(std::move(resp)), 0);
            }
            updateCfg_(cfg, true);
            json::Object resp;
            resp["ok"] = true;
            resp["partnerAccountExists"] = partnerAccountExists;
            resp["warning"] = warning;
            resp["config"] = MaskConfigForUi(cfg);
            return json::Dump(json::Value(std::move(resp)), 0);
        }

        if (cmd == "CANCEL_PARTNER_INVITE") {
            auto cfg = getCfg_();
            if (cfg.accountability.partnerLinkStatus == "active") {
                return "{\"ok\":false,\"error\":\"الشريك نشط ومقفل بالفعل — استخدم طلب فك الارتباط.\"}";
            }
            std::string err;
            if (partnerSync_) partnerSync_->CancelPendingInvite(cfg, err);
            updateCfg_(cfg, true);
            json::Object resp;
            resp["ok"] = true;
            resp["config"] = MaskConfigForUi(cfg);
            return json::Dump(json::Value(std::move(resp)), 0);
        }

        // Consumes the single-use offline Recovery Code (with brute-force lockout protection!)
        if (cmd == "USE_RECOVERY_CODE") {
            auto cfg = getCfg_();
            std::string code = req.Get("code").AsString();
            std::string target = req.Get("target").AsString("RESET_ACCOUNTABILITY");
            std::string err;
            if (!acc_.VerifyRecoveryCode(cfg.accountability, code, err)) {
                json::Object resp;
                resp["ok"] = false;
                resp["error"] = err;
                return json::Dump(json::Value(std::move(resp)), 0);
            }
            if (target == "UNINSTALL") {
                cfg.accountability.pendingRecoveryConsumedAlert = true;
                updateCfg_(cfg, true);
                if (partnerSync_) partnerSync_->WakeNow();
                bool ok = prepareUninstall_();
                return ok ? "{\"ok\":true,\"uninstallAuthorized\":true}" : "{\"ok\":false,\"error\":\"Uninstall prep failed\"}";
            }
            // RESET_ACCOUNTABILITY: unlocks accountability & queues critical alert for partner on reconnect
            cfg.accountability.pendingRecoveryConsumedAlert = (cfg.accountability.partnerLinkStatus == "active");
            cfg.accountability.partnerLinkStatus = "none";
            cfg.accountability.partnerLinkId.clear();
            cfg.accountability.partnerAccountEmail.clear();
            cfg.accountability.partnerSignPubKeyHex.clear();
            cfg.accountability.partnerKeyId.clear();
            cfg.accountability.partnerPinHashHex.clear();
            cfg.accountability.partnerPinSaltHex.clear();
            cfg.accountability.mode = "mobile_app";
            ClearModeSwitchUnlock();
            updateCfg_(cfg, true);
            if (partnerSync_) partnerSync_->WakeNow();
            json::Object resp;
            resp["ok"] = true;
            resp["resetDone"] = true;
            resp["config"] = MaskConfigForUi(cfg);
            return json::Dump(json::Value(std::move(resp)), 0);
        }

        if (cmd == "GET_EVENTS") {
            json::Object resp;
            resp["ok"] = true;
            resp["events"] = json::Value(eventLog_.GetRecentJson(60));
            return json::Dump(json::Value(std::move(resp)), 0);
        }

        if (cmd == "RECORD_EVENT") {
            std::string src = req.Get("source").AsString("agent");
            std::string rsn = req.Get("reason").AsString("blocked");
            std::string dtl = req.Get("detail").AsString();
            if (onEvent_) onEvent_(src, rsn, dtl);
            else eventLog_.Record(src, rsn, dtl);
            return "{\"ok\":true}";
        }

        if (cmd == "GET_UPDATE_STATUS") {
            json::Object resp;
            resp["ok"] = true;
            resp["update"] = updaterMgr_ ? json::Value(updaterMgr_->GetStatusJson()) : json::Value(json::Object{});
            return json::Dump(json::Value(std::move(resp)), 0);
        }

        if (cmd == "CHECK_UPDATE") {
            if (!updaterMgr_) return "{\"ok\":false,\"error\":\"Updater unavailable\"}";
            updaterMgr_->CheckForUpdate();
            json::Object resp;
            resp["ok"] = true;
            resp["update"] = json::Value(updaterMgr_->GetStatusJson());
            return json::Dump(json::Value(std::move(resp)), 0);
        }

        if (cmd == "INSTALL_UPDATE") {
            if (!updaterMgr_) return "{\"ok\":false,\"error\":\"Updater unavailable\"}";
            std::string err;
            bool started = updaterMgr_->StartInstallAsync(err);
            json::Object resp;
            resp["ok"] = started;
            if (!started) resp["error"] = err;
            resp["update"] = json::Value(updaterMgr_->GetStatusJson());
            return json::Dump(json::Value(std::move(resp)), 0);
        }

        if (cmd == "UPDATE_BLOCKLIST") {
            auto res = blocklist::UpdateAdultBlocklist(L"C:\\ProgramData\\Qayd\\adult_domains.txt");
            if (res.ok && reloadBlocklist_) {
                reloadBlocklist_();
            }
            json::Object resp;
            resp["ok"] = res.ok;
            resp["domainCount"] = static_cast<int64_t>(res.domainCount);
            resp["error"] = res.error;
            return json::Dump(json::Value(std::move(resp)), 0);
        }

        if (cmd == "RECORD_BLOCKED_NEW_APP") {
            std::string exe = req.Get("exe").AsString();
            std::string path = req.Get("path").AsString();
            if (exe.empty()) return "{\"ok\":false}";
            std::string exeLower = model::ToLowerAscii(exe);
            uint64_t nowEp = accountability::AccountabilityManager::NowEpochSec();
            std::lock_guard lk(blockedNewMu_);
            auto arr = LoadBlockedNewAppsLocked();
            bool updated = false;
            for (auto& item : arr) {
                if (item.IsObject() && model::ToLowerAscii(item.Get("exe").AsString()) == exeLower) {
                    json::Object obj = item.AsObject();
                    obj["lastBlockedEpoch"] = static_cast<int64_t>(nowEp);
                    if (!path.empty()) obj["path"] = path;
                    item = json::Value(std::move(obj));
                    updated = true;
                    break;
                }
            }
            if (!updated) {
                json::Object obj;
                obj["exe"] = exe;
                obj["path"] = path;
                obj["lastBlockedEpoch"] = static_cast<int64_t>(nowEp);
                arr.insert(arr.begin(), json::Value(std::move(obj)));
                if (arr.size() > 50) arr.resize(50);
            }
            SaveBlockedNewAppsLocked(arr);
            return "{\"ok\":true}";
        }

        if (cmd == "GET_BLOCKED_NEW_APPS") {
            std::lock_guard lk(blockedNewMu_);
            json::Object resp;
            resp["ok"] = true;
            resp["apps"] = json::Value(LoadBlockedNewAppsLocked());
            return json::Dump(json::Value(std::move(resp)), 0);
        }

        if (cmd == "DISMISS_BLOCKED_NEW_APP") {
            std::string exeLower = model::ToLowerAscii(req.Get("exe").AsString());
            std::lock_guard lk(blockedNewMu_);
            auto arr = LoadBlockedNewAppsLocked();
            json::Array filtered;
            for (const auto& item : arr) {
                if (model::ToLowerAscii(item.Get("exe").AsString()) != exeLower) filtered.push_back(item);
            }
            SaveBlockedNewAppsLocked(filtered);
            return "{\"ok\":true}";
        }

        // Grants a 2-minute safe window to re-add the Qayd extension (restricted to extensions & home page only,
        // with rate-limiting: max 2 consecutive attempts per 10 minutes before a 5-minute cooldown).
        if (cmd == "ALLOW_EXT_REINSTALL") {
            uint64_t nowEp = accountability::AccountabilityManager::NowEpochSec();
            std::string browser = model::ToLowerAscii(model::TrimUtf8(req.Get("browser").AsString("auto")));
            if (browser != "chrome" && browser != "edge" && browser != "brave" &&
                browser != "opera" && browser != "vivaldi" && browser != "firefox") {
                browser = "auto";
            }

            bool notifyAbuse = false;
            std::string abuseDetail;
            json::Object resp;
            {
                std::lock_guard lk(extGraceMu_);
                uint64_t curUntil = extReinstallUntilEpoch_.load();
                if (curUntil > 0 && nowEp < curUntil &&
                    (extReinstallTargetBrowser_ == browser || browser == "auto")) {
                    // Already inside an active grace window — don't consume another attempt on accidental re-click
                    resp["ok"] = true;
                    resp["graceUntilEpoch"] = static_cast<int64_t>(curUntil);
                    resp["remainingSeconds"] = static_cast<int64_t>(curUntil - nowEp);
                    resp["remainingAttempts"] = std::max(0, 2 - extReinstallAttempts_);
                    resp["targetBrowser"] = extReinstallTargetBrowser_;
                    return json::Dump(json::Value(std::move(resp)), 0);
                }

                if (extReinstallCooldownUntilEpoch_ > 0 && nowEp < extReinstallCooldownUntilEpoch_) {
                    uint64_t rem = extReinstallCooldownUntilEpoch_ - nowEp;
                    resp["ok"] = false;
                    resp["cooldownSeconds"] = static_cast<int64_t>(rem);
                    resp["error"] = "تم استخدام مهلة إعادة التركيب مرتين دون إعادة الإضافة — انتظر " +
                                    std::to_string((rem + 59) / 60) + " دقيقة ثم حاول مجدداً.";
                    return json::Dump(json::Value(std::move(resp)), 0);
                }

                if (extReinstallWindowStartEpoch_ == 0 || (nowEp - extReinstallWindowStartEpoch_) > 600ULL) {
                    extReinstallWindowStartEpoch_ = nowEp;
                    extReinstallAttempts_ = 0;
                }

                if (extReinstallAttempts_ >= 2) {
                    extReinstallCooldownUntilEpoch_ = nowEp + 300ULL;
                    notifyAbuse = true;
                    abuseDetail = browser;
                    resp["ok"] = false;
                    resp["cooldownSeconds"] = static_cast<int64_t>(300);
                    resp["error"] = "تم استخدام مهلة إعادة التركيب مرتين متتاليتين دون إعادة تفعيل الإضافة — فُرض انتظار 5 دقائق.";
                } else {
                    ++extReinstallAttempts_;
                    uint64_t until = nowEp + 120ULL;
                    extReinstallUntilEpoch_.store(until);
                    extReinstallTargetBrowser_ = browser;
                    resp["ok"] = true;
                    resp["graceUntilEpoch"] = static_cast<int64_t>(until);
                    resp["remainingSeconds"] = static_cast<int64_t>(120);
                    resp["remainingAttempts"] = std::max(0, 2 - extReinstallAttempts_);
                    resp["targetBrowser"] = browser;
                }
            }
            if (notifyAbuse && onEvent_) {
                onEvent_("tamper", "تكرار طلب مهلة إعادة تركيب الإضافة بدون تفعيلها", abuseDetail);
            }
            return json::Dump(json::Value(std::move(resp)), 0);
        }

        if (cmd == "CANCEL_UNLOCK") {
            // Disabled bulk wipe to prevent DoS cancellation of active time-delay challenges
            return "{\"ok\":false,\"error\":\"Use CANCEL_ACTION with a specific requestId\"}";
        }

        if (cmd == "CANCEL_ACTION") {
            std::string reqId = req.Get("requestId").AsString();
            std::string mode;
            if (acc_.CancelChallenge(reqId, &mode) && mode == "mobile_app" && partnerSync_) {
                partnerSync_->CancelRemoteRequestAsync(reqId);
            }
            return "{\"ok\":true}";
        }

        if (cmd == "CANCEL_MODE_SWITCH") {
            ClearModeSwitchUnlock();
            return "{\"ok\":true}";
        }

        // Instant tightening mutations — NEVER require partner approval!
        if (cmd == "TIGHTEN_ACTION") {
            auto cfg = getCfg_();
            std::string op = req.Get("op").AsString();
            const auto& payload = req.Get("payload");
            std::string err;
            if (!ApplyTightenMutation(cfg, op, payload, err)) {
                json::Object resp;
                resp["ok"] = false;
                resp["error"] = err;
                return json::Dump(json::Value(std::move(resp)), 0);
            }
            updateCfg_(cfg, true);
            json::Object resp;
            resp["ok"] = true;
            resp["config"] = MaskConfigForUi(cfg);
            return json::Dump(json::Value(std::move(resp)), 0);
        }

        // Per-action single-purpose approval request (BlockerHero-style!)
        if (cmd == "REQUEST_ACTION") {
            auto cfg = getCfg_();
            std::string actionType = req.Get("actionType").AsString();
            std::string label = req.Get("label").AsString(actionType);
            const auto& payload = req.Get("payload");

            if (actionType == "SWITCH_ACCOUNTABILITY_MODE") {
                std::string targetMode = payload.Get("targetMode").AsString();
                if (!IsValidSelectableAccountabilityMode(targetMode)) {
                    return "{\"ok\":false,\"error\":\"طريقة أمان غير صالحة.\"}";
                }
                if (targetMode == cfg.accountability.mode) {
                    return "{\"ok\":false,\"error\":\"هذه الطريقة مفعّلة بالفعل.\"}";
                }
                if (!IsStrictAccountabilityConfigured(cfg)) {
                    return "{\"ok\":true,\"appliedImmediately\":true,\"unlockedTargetMode\":\"" + targetMode + "\"}";
                }
            }

            bool isAuthorizedModeSwitch = false;
            if (actionType == "CHANGE_ACCOUNTABILITY") {
                std::string newMode = payload.Get("mode").AsString();
                if (IsValidSelectableAccountabilityMode(newMode) && IsModeSwitchUnlockedFor(newMode)) {
                    isAuthorizedModeSwitch = true;
                }
            }

            if (!IsStrictAccountabilityConfigured(cfg) || isAuthorizedModeSwitch) {
                if (isAuthorizedModeSwitch) {
                    std::string newMode = payload.Get("mode").AsString();
                    if (newMode == "partner_pin" && payload.Get("partnerPinPlain").AsString().size() < 4) {
                        return "{\"ok\":false,\"error\":\"اختر رمز شريك من 4 خانات على الأقل.\"}";
                    }
                    if (newMode == "mobile_app" && cfg.accountability.partnerLinkStatus != "active") {
                        return "{\"ok\":false,\"error\":\"أرسل دعوة الربط وانتظر قبول شريك الأمان داخل تطبيق قَيد أولاً قبل حفظ الطريقة.\"}";
                    }
                }
                bool isUninstall = false;
                std::string err;
                if (!ApplyScopedLoosenMutation(cfg, actionType, payload, isUninstall, err)) {
                    json::Object resp;
                    resp["ok"] = false;
                    resp["error"] = err;
                    return json::Dump(json::Value(std::move(resp)), 0);
                }
                if (!isUninstall) {
                    if (isAuthorizedModeSwitch) {
                        ClearModeSwitchUnlock();
                    }
                    updateCfg_(cfg, true);
                }
                json::Object resp;
                resp["ok"] = true;
                resp["appliedImmediately"] = true;
                resp["uninstallAuthorized"] = isUninstall;
                resp["config"] = MaskConfigForUi(cfg);
                return json::Dump(json::Value(std::move(resp)), 0);
            }

            std::string targetJson = payload.IsNull() ? "{}" : json::Dump(payload, 0);
            std::string targetHash = accountability::AccountabilityManager::Sha256HexLower(targetJson);
            std::string dedupeKey = actionType + "|" + targetHash;

            // Block duplicate pending requests for the exact same action & target (even if clicked 100 times!)
            {
                accountability::PendingChallenge existing;
                if (acc_.FindExistingPending(actionType, targetHash, existing)) {
                    json::Object resp;
                    resp["ok"] = false;
                    resp["alreadyPending"] = true;
                    resp["requestId"] = existing.requestId;
                    resp["message"] = "يوجد طلب معلّق بالفعل لهذا الإجراء — يمكنك إلغاؤه من علامة X بجانبه أو من الطلبات المعلّقة.";
                    resp["error"] = resp["message"];
                    return json::Dump(json::Value(std::move(resp)), 0);
                }
            }

            // Guard against concurrent double-click races while submitting to Supabase/FCM
            {
                std::lock_guard lk(inFlightReqMu_);
                if (!inFlightReqKeys_.insert(dedupeKey).second) {
                    json::Object resp;
                    resp["ok"] = false;
                    resp["alreadyPending"] = true;
                    resp["message"] = "جارٍ إرسال الطلب بالفعل — يُرجى الانتظار لحظة.";
                    resp["error"] = resp["message"];
                    return json::Dump(json::Value(std::move(resp)), 0);
                }
            }
            struct InFlightGuard {
                std::mutex& m;
                std::unordered_set<std::string>& s;
                std::string k;
                ~InFlightGuard() { std::lock_guard lk(m); s.erase(k); }
            } guard{ inFlightReqMu_, inFlightReqKeys_, dedupeKey };

            if (cfg.accountability.mode == "mobile_app") {
                if (!partnerSync_) {
                    return "{\"ok\":false,\"error\":\"خدمة مزامنة تطبيق قَيد غير جاهزة.\"}";
                }
                std::string reqId = accountability::AccountabilityManager::GenerateRequestId();
                std::string remoteUuid, subErr;
                if (!partnerSync_->SubmitApprovalRequest(cfg, reqId, actionType, label, targetHash, remoteUuid, subErr)) {
                    json::Object resp;
                    resp["ok"] = false;
                    resp["message"] = subErr;
                    resp["error"] = subErr;
                    return json::Dump(json::Value(std::move(resp)), 0);
                }
                accountability::PendingChallenge ch;
                ch.requestId = reqId;
                ch.remoteRequestUuid = remoteUuid;
                ch.action = actionType;
                ch.detail = label;
                ch.targetJson = targetJson;
                ch.targetSha256 = targetHash;
                ch.mode = "mobile_app";
                ch.createdEpoch = accountability::AccountabilityManager::NowEpochSec();
                ch.expiryEpoch = ch.createdEpoch + 86400ULL;
                ch.readyAfterTickMs = accountability::AccountabilityManager::NowTickMs();
                ch.readyAtEpoch = ch.createdEpoch;
                acc_.RegisterMobileChallenge(ch);

                json::Object resp;
                resp["ok"] = true;
                resp["appliedImmediately"] = false;
                resp["mode"] = "mobile_app";
                resp["requestId"] = reqId;
                resp["delaySeconds"] = 0;
                resp["message"] = "تم إرسال الطلب إلى تطبيق قَيد على جوال شريك الأمان — بانتظار قراره (سماح / رفض).";
                resp["label"] = label;
                return json::Dump(json::Value(std::move(resp)), 0);
            }

            auto res = acc_.CreateChallenge(cfg, actionType, label, targetJson);
            json::Object resp;
            resp["ok"] = res.ok;
            resp["alreadyPending"] = res.alreadyPending;
            resp["appliedImmediately"] = false;
            resp["mode"] = cfg.accountability.mode;
            resp["requestId"] = res.requestId;
            resp["delaySeconds"] = static_cast<int64_t>(res.readyDelaySeconds);
            resp["message"] = res.message;
            resp["label"] = label;
            return json::Dump(json::Value(std::move(resp)), 0);
        }

        // Verifies code bound to ONE specific Request ID and applies ONLY that single action!
        if (cmd == "CONFIRM_ACTION") {
            auto cfg = getCfg_();
            std::string reqId = req.Get("requestId").AsString();
            std::string code = req.Get("code").AsString();
            accountability::PendingChallenge ch;
            std::string err;
            if (!acc_.VerifyAndConsumeChallenge(cfg.accountability, reqId, code, ch, err)) {
                json::Object resp;
                resp["ok"] = false;
                resp["error"] = err;
                return json::Dump(json::Value(std::move(resp)), 0);
            }

            json::Value payload;
            if (!ch.targetJson.empty()) json::Parse(ch.targetJson, payload);

            // Switching accountability mode unlocks ONLY the chosen target mode's settings panel for 10 minutes
            // without altering the currently active accountability lock until the new mode is saved & verified!
            if (ch.action == "SWITCH_ACCOUNTABILITY_MODE") {
                std::string targetMode = payload.Get("targetMode").AsString();
                if (!IsValidSelectableAccountabilityMode(targetMode)) {
                    return "{\"ok\":false,\"error\":\"طريقة أمان غير صالحة.\"}";
                }
                uint64_t nowEp = accountability::AccountabilityManager::NowEpochSec();
                {
                    std::lock_guard lk(modeSwitchMu_);
                    unlockedTargetMode_ = targetMode;
                    modeSwitchUnlockUntilEpoch_ = nowEp + 600ULL;
                }
                json::Object resp;
                resp["ok"] = true;
                resp["action"] = ch.action;
                resp["unlockedTargetMode"] = targetMode;
                resp["unlockedTargetModeRemainingSec"] = static_cast<int64_t>(600);
                resp["label"] = ch.detail;
                resp["config"] = MaskConfigForUi(cfg);
                return json::Dump(json::Value(std::move(resp)), 0);
            }

            bool isUninstall = false;
            if (!ApplyScopedLoosenMutation(cfg, ch.action, payload, isUninstall, err)) {
                json::Object resp;
                resp["ok"] = false;
                resp["error"] = err;
                return json::Dump(json::Value(std::move(resp)), 0);
            }
            if (!isUninstall) {
                if (ch.action == "CHANGE_ACCOUNTABILITY") ClearModeSwitchUnlock();
                updateCfg_(cfg, true);
            }

            json::Object resp;
            resp["ok"] = true;
            resp["action"] = ch.action;
            resp["field"] = payload.Get("field").AsString();
            resp["label"] = ch.detail;
            resp["uninstallAuthorized"] = isUninstall;
            resp["config"] = MaskConfigForUi(cfg);
            return json::Dump(json::Value(std::move(resp)), 0);
        }

        if (cmd == "UPDATE_CONFIG") {
            auto curCfg = getCfg_();
            const auto& cfgObj = req.Get("config");
            if (!cfgObj.IsObject()) {
                return "{\"ok\":false,\"error\":\"Missing config object\"}";
            }

            model::ShieldConfig newCfg = curCfg;
            std::string serializedNew = json::Dump(cfgObj, 0);
            if (!config::DeserializeConfig(serializedNew, newCfg)) {
                return "{\"ok\":false,\"error\":\"Failed to parse new config\"}";
            }

            // Preserve protected DPAPI secrets, Partner Link crypto state, & PIN/Recovery hashes
            newCfg.accountability.deviceId = curCfg.accountability.deviceId;
            newCfg.accountability.partnerSecretEncB64 = curCfg.accountability.partnerSecretEncB64;
            newCfg.accountability.deviceTokenEncB64 = curCfg.accountability.deviceTokenEncB64;
            newCfg.accountability.supabaseDeviceUuid = curCfg.accountability.supabaseDeviceUuid;
            newCfg.accountability.ownerAccountEmail = curCfg.accountability.ownerAccountEmail;
            newCfg.accountability.partnerAccountEmail = curCfg.accountability.partnerAccountEmail;
            newCfg.accountability.partnerLinkId = curCfg.accountability.partnerLinkId;
            newCfg.accountability.partnerLinkStatus = curCfg.accountability.partnerLinkStatus;
            newCfg.accountability.partnerSignPubKeyHex = curCfg.accountability.partnerSignPubKeyHex;
            newCfg.accountability.partnerKeyId = curCfg.accountability.partnerKeyId;
            newCfg.accountability.pendingRecoveryConsumedAlert = curCfg.accountability.pendingRecoveryConsumedAlert;
            newCfg.accountability.partnerPinSaltHex = curCfg.accountability.partnerPinSaltHex;
            newCfg.accountability.partnerPinHashHex = curCfg.accountability.partnerPinHashHex;
            newCfg.accountability.recoveryCodeSaltHex = curCfg.accountability.recoveryCodeSaltHex;
            newCfg.accountability.recoveryCodeHashHex = curCfg.accountability.recoveryCodeHashHex;

            std::string newPinPlain = req.Get("partnerPinPlain").AsString();
            bool changingPin = !newPinPlain.empty();

            bool strictConfigured = IsStrictAccountabilityConfigured(curCfg);
            if (strictConfigured && (changingPin || !IsOnlyTighteningChange(curCfg, newCfg))) {
                if (!acc_.ValidateSession(token, "UNLOCK_SETTINGS")) {
                    return "{\"ok\":false,\"error\":\"Accountability unlock session required\"}";
                }
            }

            if (changingPin) {
                std::string saltHex = crypto::ToHex(crypto::RandomBytes(16));
                newCfg.accountability.partnerPinSaltHex = saltHex;
                newCfg.accountability.partnerPinHashHex = accountability::AccountabilityManager::HashPartnerPin(saltHex, newPinPlain);
            }

            updateCfg_(newCfg, true);
            return "{\"ok\":true}";
        }

        if (cmd == "PREPARE_UNINSTALL") {
            auto curCfg = getCfg_();
            bool strictConfigured = IsStrictAccountabilityConfigured(curCfg);
            if (strictConfigured && !acc_.ValidateSession(token, "UNINSTALL")) {
                return "{\"ok\":false,\"error\":\"Accountability partner approval required for uninstall\"}";
            }
            bool ok = prepareUninstall_();
            return ok ? "{\"ok\":true}" : "{\"ok\":false,\"error\":\"Uninstall preparation failed\"}";
        }

        return "{\"ok\":false,\"error\":\"Unknown command\"}";
    }

    void HandlePipeClient(HANDLE hPipe) {
        std::string req;
        char buf[8192];
        DWORD bytesRead = 0;
        while (ReadFile(hPipe, buf, sizeof(buf), &bytesRead, nullptr) && bytesRead > 0) {
            req.append(buf, bytesRead);
            if (req.find('\n') != std::string::npos || bytesRead < sizeof(buf)) break;
        }
        while (!req.empty() && (req.back() == '\n' || req.back() == '\r')) req.pop_back();

        std::string resp = ProcessRequest(req) + "\n";
        DWORD bytesWritten = 0;
        WriteFile(hPipe, resp.data(), static_cast<DWORD>(resp.size()), &bytesWritten, nullptr);
        FlushFileBuffers(hPipe);
        DisconnectNamedPipe(hPipe);
        CloseHandle(hPipe);
    }

    void ServerLoop() {
        // Allow SYSTEM + Administrators + Authenticated Users to connect to pipe
        // (authorization for mutations is enforced inside ProcessRequest via Accountability sessions)
        PSECURITY_DESCRIPTOR pSd = nullptr;
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:(A;;GA;;;SY)(A;;GRGW;;;BA)(A;;GRGW;;;AU)",
            SDDL_REVISION_1, &pSd, nullptr);

        SECURITY_ATTRIBUTES sa{};
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = pSd;
        sa.bInheritHandle = FALSE;

        while (running_) {
            HANDLE hPipe = CreateNamedPipeW(
                L"\\\\.\\pipe\\QaydCore",
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                PIPE_UNLIMITED_INSTANCES,
                65536,
                65536,
                0,
                pSd ? &sa : nullptr);

            if (hPipe == INVALID_HANDLE_VALUE) {
                Sleep(250);
                continue;
            }

            BOOL connected = ConnectNamedPipe(hPipe, nullptr) ? TRUE : (GetLastError() == ERROR_PIPE_CONNECTED);
            if (!running_) {
                CloseHandle(hPipe);
                break;
            }
            if (connected) {
                std::thread(&PipeServer::HandlePipeClient, this, hPipe).detach();
            } else {
                CloseHandle(hPipe);
            }
        }

        if (pSd) LocalFree(pSd);
    }
};

} // namespace qayd::ipc
