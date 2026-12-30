#pragma once

#include "config_model.hpp"
#include "json_lite.hpp"
#include "win_crypto.hpp"

#include <fstream>
#include <sstream>
#include <string>

namespace qayd::config {

inline json::Value SerializeConfig(const model::ShieldConfig& cfg) {
    json::Object root;
    root["protectionEnabled"] = cfg.protectionEnabled;
    root["strictTamperLock"] = cfg.strictTamperLock;
    root["blockAdultSites"] = cfg.blockAdultSites;
    root["enforceSafeSearch"] = cfg.enforceSafeSearch;
    root["enforceYouTubeSafeSearch"] = cfg.enforceYouTubeSafeSearch;
    root["blockDoH"] = cfg.blockDoH;
    root["blockUnsupportedBrowsers"] = cfg.blockUnsupportedBrowsers;
    root["blockNewApps"] = cfg.blockNewApps;
    root["blockVirtualMachines"] = cfg.blockVirtualMachines;
    root["blockVpnApps"] = cfg.blockVpnApps;
    root["focusModeForceEnabled"] = cfg.focusModeForceEnabled;
    root["focusDefaultMinutes"] = cfg.focusDefaultMinutes;
    root["focusActiveUntilEpoch"] = static_cast<int64_t>(cfg.focusActiveUntilEpoch);
    root["focusUndoUntilEpoch"] = static_cast<int64_t>(cfg.focusUndoUntilEpoch);
    root["enforceExtensionLock"] = cfg.enforceExtensionLock;
    root["disableIncognito"] = cfg.disableIncognito;
    root["blockYouTubeShorts"] = cfg.blockYouTubeShorts;
    root["blockInstagramReels"] = cfg.blockInstagramReels;
    root["blockTikTok"] = cfg.blockTikTok;
    root["blockImageVideoSearch"] = cfg.blockImageVideoSearch;
    root["blockWhatsAppChannels"] = cfg.blockWhatsAppChannels;
    root["blockTelegramSearch"] = cfg.blockTelegramSearch;
    root["showBlockScreen"] = cfg.showBlockScreen;
    root["notifyPartnerOnTamper"] = cfg.notifyPartnerOnTamper;
    root["motivationalMessage"] = cfg.motivationalMessage;
    root["upstreamDnsPrimary"] = cfg.upstreamDnsPrimary;
    root["upstreamDnsSecondary"] = cfg.upstreamDnsSecondary;

    auto toJsonStrArray = [](const std::vector<std::string>& vec) {
        json::Array arr;
        for (const auto& s : vec) arr.emplace_back(s);
        return json::Value(std::move(arr));
    };

    root["allowedBrowsers"] = toJsonStrArray(cfg.allowedBrowsers);
    root["blockedDomains"] = toJsonStrArray(cfg.blockedDomains);
    root["blockedApps"] = toJsonStrArray(cfg.blockedApps);
    root["globalKeywords"] = toJsonStrArray(cfg.globalKeywords);
    root["approvedApps"] = toJsonStrArray(cfg.approvedApps);

    json::Array domExArr;
    for (const auto& ex : cfg.domainExceptions) {
        json::Object o;
        o["domain"] = ex.domain;
        o["mode"] = (ex.mode == model::ExceptionMode::ExemptAllKeywords) ? "exempt_all_keywords" : "exempt_keywords";
        o["keywords"] = toJsonStrArray(ex.keywords);
        domExArr.emplace_back(std::move(o));
    }
    root["domainExceptions"] = json::Value(std::move(domExArr));

    json::Array appExArr;
    for (const auto& ex : cfg.appExceptions) {
        json::Object o;
        o["processName"] = ex.processName;
        o["mode"] = (ex.mode == model::ExceptionMode::ExemptAllKeywords) ? "exempt_all_keywords" : "exempt_keywords";
        o["keywords"] = toJsonStrArray(ex.keywords);
        appExArr.emplace_back(std::move(o));
    }
    root["appExceptions"] = json::Value(std::move(appExArr));

    json::Array focusArr;
    for (const auto& f : cfg.focusSchedules) {
        json::Object o;
        o["name"] = f.name;
        o["enabled"] = f.enabled;
        o["daysMask"] = static_cast<int>(f.daysMask);
        o["startMinutes"] = f.startMinutes;
        o["endMinutes"] = f.endMinutes;
        o["whitelistedApps"] = toJsonStrArray(f.whitelistedApps);
        focusArr.emplace_back(std::move(o));
    }
    root["focusSchedules"] = json::Value(std::move(focusArr));

    json::Object acc;
    acc["mode"] = cfg.accountability.mode;
    acc["partnerName"] = cfg.accountability.partnerName;
    acc["ownerAccountEmail"] = cfg.accountability.ownerAccountEmail;
    acc["partnerAccountEmail"] = cfg.accountability.partnerAccountEmail;
    acc["partnerLinkId"] = cfg.accountability.partnerLinkId;
    acc["partnerLinkStatus"] = cfg.accountability.partnerLinkStatus;
    acc["partnerSignPubKeyHex"] = cfg.accountability.partnerSignPubKeyHex;
    acc["partnerKeyId"] = cfg.accountability.partnerKeyId;
    acc["supabaseDeviceUuid"] = cfg.accountability.supabaseDeviceUuid;
    acc["deviceTokenEncB64"] = cfg.accountability.deviceTokenEncB64;
    acc["pendingRecoveryConsumedAlert"] = cfg.accountability.pendingRecoveryConsumedAlert;
    acc["timeDelayMinutes"] = cfg.accountability.timeDelayMinutes;
    acc["deviceId"] = cfg.accountability.deviceId;
    acc["partnerSecretEncB64"] = cfg.accountability.partnerSecretEncB64;
    acc["partnerPinSaltHex"] = cfg.accountability.partnerPinSaltHex;
    acc["partnerPinHashHex"] = cfg.accountability.partnerPinHashHex;
    acc["recoveryCodeSaltHex"] = cfg.accountability.recoveryCodeSaltHex;
    acc["recoveryCodeHashHex"] = cfg.accountability.recoveryCodeHashHex;
    root["accountability"] = json::Value(std::move(acc));

    return json::Value(std::move(root));
}

inline bool DeserializeConfig(const std::string& jsonText, model::ShieldConfig& cfg) {
    json::Value root;
    if (!json::Parse(jsonText, root) || !root.IsObject()) return false;

    auto readBool = [&](const char* k, bool def) {
        const auto& v = root.Get(k);
        return v.IsBool() ? v.AsBool(def) : def;
    };
    auto readStr = [&](const char* k, const std::string& def) {
        const auto& v = root.Get(k);
        return v.IsString() ? v.AsString(def) : def;
    };
    auto readStrArray = [&](const json::Value& arrVal, std::vector<std::string>& out) {
        if (!arrVal.IsArray()) return;
        out.clear();
        for (const auto& item : arrVal.AsArray()) {
            if (item.IsString() && !item.AsString().empty()) {
                out.push_back(item.AsString());
            }
        }
    };

    cfg.protectionEnabled = readBool("protectionEnabled", true);
    cfg.strictTamperLock = readBool("strictTamperLock", true);
    cfg.blockAdultSites = readBool("blockAdultSites", true);
    cfg.enforceSafeSearch = readBool("enforceSafeSearch", true);
    cfg.enforceYouTubeSafeSearch = readBool("enforceYouTubeSafeSearch", true);
    cfg.blockDoH = readBool("blockDoH", true);
    cfg.blockUnsupportedBrowsers = readBool("blockUnsupportedBrowsers", true);
    cfg.blockNewApps = readBool("blockNewApps", false);
    cfg.blockVirtualMachines = readBool("blockVirtualMachines", false);
    cfg.blockVpnApps = readBool("blockVpnApps", false);
    cfg.focusModeForceEnabled = readBool("focusModeForceEnabled", false);
    cfg.focusDefaultMinutes = static_cast<int>(root.Get("focusDefaultMinutes").AsInt(60));
    if (cfg.focusDefaultMinutes < 1) cfg.focusDefaultMinutes = 60;
    if (cfg.focusDefaultMinutes > 1440) cfg.focusDefaultMinutes = 1440;
    {
        int64_t ep = root.Get("focusActiveUntilEpoch").AsInt(0);
        cfg.focusActiveUntilEpoch = (ep > 0) ? static_cast<uint64_t>(ep) : 0ULL;
        int64_t uep = root.Get("focusUndoUntilEpoch").AsInt(0);
        cfg.focusUndoUntilEpoch = (uep > 0) ? static_cast<uint64_t>(uep) : 0ULL;
    }
    cfg.enforceExtensionLock = readBool("enforceExtensionLock", false);
    cfg.disableIncognito = readBool("disableIncognito", true);
    cfg.blockYouTubeShorts = readBool("blockYouTubeShorts", false);
    cfg.blockInstagramReels = readBool("blockInstagramReels", false);
    cfg.blockTikTok = readBool("blockTikTok", false);
    cfg.blockImageVideoSearch = readBool("blockImageVideoSearch", false);
    cfg.blockWhatsAppChannels = readBool("blockWhatsAppChannels", false);
    cfg.blockTelegramSearch = readBool("blockTelegramSearch", false);
    cfg.showBlockScreen = readBool("showBlockScreen", true);
    cfg.notifyPartnerOnTamper = readBool("notifyPartnerOnTamper", false);
    cfg.motivationalMessage = readStr("motivationalMessage",
        "غضّ البصر راحة للقلب وصفاء للذهن — أنت أقوى من هذه اللحظة.");
    cfg.upstreamDnsPrimary = readStr("upstreamDnsPrimary", "1.1.1.3");
    cfg.upstreamDnsSecondary = readStr("upstreamDnsSecondary", "94.140.14.15");

    readStrArray(root.Get("allowedBrowsers"), cfg.allowedBrowsers);
    // Always purge Yandex from allowed browsers even if present in legacy configs
    cfg.allowedBrowsers.erase(
        std::remove_if(cfg.allowedBrowsers.begin(), cfg.allowedBrowsers.end(),
                       [](const std::string& b) {
                           std::string lb = model::ToLowerAscii(b);
                           return lb == "yandex.exe" || lb == "browser.exe";
                       }),
        cfg.allowedBrowsers.end());
    if (cfg.allowedBrowsers.empty()) {
        cfg.allowedBrowsers = { "chrome.exe", "msedge.exe", "firefox.exe" };
    }
    readStrArray(root.Get("blockedDomains"), cfg.blockedDomains);
    readStrArray(root.Get("blockedApps"), cfg.blockedApps);
    readStrArray(root.Get("globalKeywords"), cfg.globalKeywords);
    readStrArray(root.Get("approvedApps"), cfg.approvedApps);

    if (root.Get("domainExceptions").IsArray()) {
        cfg.domainExceptions.clear();
        for (const auto& item : root.Get("domainExceptions").AsArray()) {
            if (!item.IsObject()) continue;
            model::DomainKeywordException ex;
            ex.domain = item.Get("domain").AsString();
            std::string mode = item.Get("mode").AsString("exempt_keywords");
            ex.mode = (mode == "exempt_all_keywords")
                          ? model::ExceptionMode::ExemptAllKeywords
                          : model::ExceptionMode::ExemptSpecificKeywords;
            readStrArray(item.Get("keywords"), ex.keywords);
            if (!ex.domain.empty()) cfg.domainExceptions.push_back(std::move(ex));
        }
    }

    if (root.Get("appExceptions").IsArray()) {
        cfg.appExceptions.clear();
        for (const auto& item : root.Get("appExceptions").AsArray()) {
            if (!item.IsObject()) continue;
            model::AppKeywordException ex;
            ex.processName = item.Get("processName").AsString();
            std::string mode = item.Get("mode").AsString("exempt_keywords");
            ex.mode = (mode == "exempt_all_keywords")
                          ? model::ExceptionMode::ExemptAllKeywords
                          : model::ExceptionMode::ExemptSpecificKeywords;
            readStrArray(item.Get("keywords"), ex.keywords);
            if (!ex.processName.empty()) cfg.appExceptions.push_back(std::move(ex));
        }
    }

    if (root.Get("focusSchedules").IsArray()) {
        cfg.focusSchedules.clear();
        for (const auto& item : root.Get("focusSchedules").AsArray()) {
            if (!item.IsObject()) continue;
            model::FocusSchedule f;
            f.name = item.Get("name").AsString("Focus");
            f.enabled = item.Get("enabled").AsBool(true);
            f.daysMask = static_cast<uint8_t>(item.Get("daysMask").AsInt(0x7F));
            f.startMinutes = static_cast<int>(item.Get("startMinutes").AsInt(22 * 60 + 30));
            f.endMinutes = static_cast<int>(item.Get("endMinutes").AsInt(6 * 60));
            readStrArray(item.Get("whitelistedApps"), f.whitelistedApps);
            cfg.focusSchedules.push_back(std::move(f));
        }
    }

    const auto& acc = root.Get("accountability");
    if (acc.IsObject()) {
        std::string rawMode = acc.Get("mode").AsString("mobile_app");
        if (rawMode == "email" || rawMode == "email_and_delay") rawMode = "mobile_app";
        cfg.accountability.mode = rawMode;
        cfg.accountability.partnerName = acc.Get("partnerName").AsString();
        cfg.accountability.ownerAccountEmail = acc.Get("ownerAccountEmail").AsString();
        cfg.accountability.partnerAccountEmail = acc.Get("partnerAccountEmail").AsString();
        cfg.accountability.partnerLinkId = acc.Get("partnerLinkId").AsString();
        cfg.accountability.partnerLinkStatus = acc.Get("partnerLinkStatus").AsString("none");
        cfg.accountability.partnerSignPubKeyHex = acc.Get("partnerSignPubKeyHex").AsString();
        cfg.accountability.partnerKeyId = acc.Get("partnerKeyId").AsString();
        cfg.accountability.supabaseDeviceUuid = acc.Get("supabaseDeviceUuid").AsString();
        cfg.accountability.deviceTokenEncB64 = acc.Get("deviceTokenEncB64").AsString();
        cfg.accountability.pendingRecoveryConsumedAlert = acc.Get("pendingRecoveryConsumedAlert").AsBool(false);
        cfg.accountability.timeDelayMinutes = static_cast<int>(acc.Get("timeDelayMinutes").AsInt(1440));
        cfg.accountability.deviceId = acc.Get("deviceId").AsString();
        cfg.accountability.partnerSecretEncB64 = acc.Get("partnerSecretEncB64").AsString();
        cfg.accountability.partnerPinSaltHex = acc.Get("partnerPinSaltHex").AsString();
        cfg.accountability.partnerPinHashHex = acc.Get("partnerPinHashHex").AsString();
        cfg.accountability.recoveryCodeSaltHex = acc.Get("recoveryCodeSaltHex").AsString();
        cfg.accountability.recoveryCodeHashHex = acc.Get("recoveryCodeHashHex").AsString();
    }

    return true;
}

inline void EnsureAccountabilityIdentity(model::ShieldConfig& cfg) {
    if (cfg.accountability.deviceId.empty()) {
        cfg.accountability.deviceId = crypto::ToHex(crypto::RandomBytes(8));
    }
    if (cfg.accountability.partnerSecretEncB64.empty()) {
        auto secret = crypto::RandomBytes(32);
        std::string hexSecret = crypto::ToHex(secret);
        cfg.accountability.partnerSecretEncB64 = crypto::DpapiProtectString(hexSecret);
    }
}

inline bool LoadConfigFromFile(const std::wstring& path, model::ShieldConfig& cfg) {
    std::ifstream ifs(path.c_str(), std::ios::binary);
    if (!ifs.is_open()) return false;
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return DeserializeConfig(oss.str(), cfg);
}

inline bool SaveConfigToFile(const std::wstring& path, const model::ShieldConfig& cfg) {
    std::string content = json::Dump(SerializeConfig(cfg), 2);
    std::wstring tmpPath = path + L".tmp";
    {
        std::ofstream ofs(tmpPath.c_str(), std::ios::binary | std::ios::trunc);
        if (!ofs.is_open()) return false;
        ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
        ofs.flush();
        if (!ofs.good()) return false;
    }
    return MoveFileExW(tmpPath.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != FALSE;
}

} // namespace qayd::config
