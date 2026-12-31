#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "../common/config_model.hpp"
#include "../common/json_lite.hpp"
#include "../common/version.hpp"
#include "../common/win_crypto.hpp"
#include "accountability.hpp"
#include "event_log.hpp"
#include "supabase_client.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace qayd::partner_sync {

class PartnerSyncManager {
public:
    using ConfigGetter = std::function<model::ShieldConfig()>;
    using ConfigUpdater = std::function<void(const model::ShieldConfig&, bool saveToDisk)>;
    using ApprovedActionExecutor = std::function<bool(const accountability::PendingChallenge& ch, std::string& outErr)>;

    PartnerSyncManager(accountability::AccountabilityManager& acc,
                       events::EventLog& eventLog,
                       ConfigGetter getCfg,
                       ConfigUpdater updateCfg)
        : acc_(acc),
          eventLog_(eventLog),
          getCfg_(std::move(getCfg)),
          updateCfg_(std::move(updateCfg)) {}

    ~PartnerSyncManager() { Stop(); }

    void SetApprovedExecutor(ApprovedActionExecutor cb) {
        onApproved_ = std::move(cb);
    }

    void Start() {
        if (running_.exchange(true)) return;
        worker_ = std::thread(&PartnerSyncManager::SyncLoop, this);
    }

    void Stop() {
        if (!running_.exchange(false)) return;
        WakeNow();
        if (worker_.joinable()) worker_.join();
    }

    void WakeNow() {
        {
            std::lock_guard lk(cvMu_);
            wakeRequested_ = true;
        }
        cv_.notify_all();
    }

    bool IsOnline() const { return lastSyncOk_.load(); }
    int64_t LastSyncAgeSec() const {
        uint64_t last = lastSyncEpoch_.load();
        if (last == 0) return -1;
        uint64_t now = accountability::AccountabilityManager::NowEpochSec();
        return (now >= last) ? static_cast<int64_t>(now - last) : 0;
    }

    static std::string GetComputerNameUtf8() {
        wchar_t buf[MAX_COMPUTERNAME_LENGTH + 1]{};
        DWORD len = MAX_COMPUTERNAME_LENGTH + 1;
        if (!GetComputerNameW(buf, &len)) return "جهاز ويندوز";
        int n = WideCharToMultiByte(CP_UTF8, 0, buf, -1, nullptr, 0, nullptr, nullptr);
        if (n <= 1) return "جهاز ويندوز";
        std::string out(static_cast<size_t>(n - 1), '\0');
        WideCharToMultiByte(CP_UTF8, 0, buf, -1, out.data(), n - 1, nullptr, nullptr);
        return out;
    }

    static std::string UnprotectDeviceToken(const model::ShieldConfig& cfg) {
        if (cfg.accountability.deviceTokenEncB64.empty()) return "";
        return crypto::DpapiUnprotectString(cfg.accountability.deviceTokenEncB64);
    }

    bool RegisterDeviceWithAuth(const std::string& accessToken,
                                const std::string& ownerEmail,
                                model::ShieldConfig& ioCfg,
                                std::string& outError) {
        json::Object body;
        body["deviceCode"] = ioCfg.accountability.deviceId;
        body["deviceName"] = GetComputerNameUtf8();
        body["platform"] = "windows";
        body["appVersion"] = version::kQaydVersion;

        auto resp = cloud::PostJson("/functions/v1/device-register", body, accessToken, "");
        if (!resp.IsSuccess()) {
            outError = resp.error.empty() ? "تعذّر تسجيل الجهاز في الخادم." : resp.error;
            return false;
        }
        json::Value doc;
        if (!json::Parse(resp.body, doc) || !doc.IsObject() || !doc.Get("ok").AsBool(false)) {
            outError = doc.IsObject() ? doc.Get("error").AsString("فشل تسجيل الجهاز.") : "استجابة غير صالحة.";
            return false;
        }

        std::string devToken = doc.Get("deviceToken").AsString();
        if (devToken.size() < 32) {
            outError = "لم يُستلم رمز جهاز صالح من الخادم.";
            return false;
        }

        ioCfg.accountability.ownerAccountEmail = doc.Get("ownerEmail").AsString(ownerEmail);
        ioCfg.accountability.supabaseDeviceUuid = doc.Get("deviceUuid").AsString();
        ioCfg.accountability.deviceTokenEncB64 = crypto::DpapiProtectString(devToken);
        SecureZeroMemory(devToken.data(), devToken.size());
        return true;
    }

    bool SendPartnerInvite(const std::string& partnerEmail,
                           const std::string& partnerName,
                           model::ShieldConfig& ioCfg,
                           std::string& outError,
                           bool* outPartnerAccountExists = nullptr,
                           std::string* outWarning = nullptr) {
        if (outPartnerAccountExists) *outPartnerAccountExists = true;
        if (outWarning) outWarning->clear();
        std::string devToken = UnprotectDeviceToken(ioCfg);
        if (devToken.empty()) {
            outError = "سجّل الدخول بحسابك أولاً قبل إرسال دعوة الربط.";
            return false;
        }
        json::Object body;
        body["op"] = "send_invite";
        body["partnerEmail"] = partnerEmail;
        body["partnerName"] = partnerName;

        auto resp = cloud::PostJson("/functions/v1/partner-link-manage", body, "", devToken);
        SecureZeroMemory(devToken.data(), devToken.size());
        if (!resp.IsSuccess()) {
            outError = resp.error.empty() ? "تعذّر إرسال دعوة الربط." : resp.error;
            return false;
        }
        json::Value doc;
        if (!json::Parse(resp.body, doc) || !doc.IsObject() || !doc.Get("ok").AsBool(false)) {
            outError = doc.IsObject() ? doc.Get("error").AsString("فشل إرسال الدعوة.") : "استجابة غير صالحة.";
            return false;
        }
        ioCfg.accountability.partnerLinkId = doc.Get("linkId").AsString();
        ioCfg.accountability.partnerLinkStatus = "pending";
        ioCfg.accountability.partnerAccountEmail = doc.Get("partnerEmail").AsString(partnerEmail);
        ioCfg.accountability.partnerName = partnerName;
        if (outPartnerAccountExists) {
            *outPartnerAccountExists = doc.Get("partnerAccountExists").AsBool(true);
        }
        if (outWarning) {
            *outWarning = doc.Get("warning").AsString();
        }
        WakeNow();
        return true;
    }

    bool CancelPendingInvite(model::ShieldConfig& ioCfg, std::string& outError) {
        std::string devToken = UnprotectDeviceToken(ioCfg);
        if (!devToken.empty()) {
            json::Object body;
            body["op"] = "cancel_invite";
            cloud::PostJson("/functions/v1/partner-link-manage", body, "", devToken);
            SecureZeroMemory(devToken.data(), devToken.size());
        }
        ioCfg.accountability.partnerLinkId.clear();
        ioCfg.accountability.partnerLinkStatus = "none";
        ioCfg.accountability.partnerAccountEmail.clear();
        ioCfg.accountability.partnerSignPubKeyHex.clear();
        ioCfg.accountability.partnerKeyId.clear();
        return true;
    }

    bool SubmitApprovalRequest(const model::ShieldConfig& cfg,
                               const std::string& requestCode,
                               const std::string& actionType,
                               const std::string& actionLabel,
                               const std::string& targetSha256,
                               std::string& outRemoteUuid,
                               std::string& outError) {
        std::string devToken = UnprotectDeviceToken(cfg);
        if (devToken.empty()) {
            outError = "الجهاز غير مسجّل في خادم الموافقات.";
            return false;
        }
        json::Object body;
        body["requestCode"] = requestCode;
        body["actionType"] = actionType;
        body["actionLabel"] = actionLabel;
        body["targetSha256"] = targetSha256;

        auto resp = cloud::PostJson("/functions/v1/request-create", body, "", devToken);
        SecureZeroMemory(devToken.data(), devToken.size());
        if (!resp.IsSuccess()) {
            outError = resp.error.empty() ? "تعذّر إرسال الطلب إلى تطبيق الشريك (تحقق من الإنترنت)." : resp.error;
            return false;
        }
        json::Value doc;
        if (!json::Parse(resp.body, doc) || !doc.IsObject() || !doc.Get("ok").AsBool(false)) {
            outError = doc.IsObject() ? doc.Get("error").AsString("فشل إرسال الطلب.") : "استجابة غير صالحة.";
            return false;
        }
        outRemoteUuid = doc.Get("remoteRequestUuid").AsString();
        WakeNow();
        return true;
    }

    void CancelRemoteRequestAsync(const std::string& requestCode) {
        auto cfg = getCfg_();
        std::string devToken = UnprotectDeviceToken(cfg);
        if (devToken.empty() || requestCode.empty()) return;
        std::thread([devToken, requestCode]() mutable {
            json::Object body;
            body["op"] = "cancel_request";
            body["requestCode"] = requestCode;
            cloud::PostJson("/functions/v1/device-sync", body, "", devToken);
            SecureZeroMemory(devToken.data(), devToken.size());
        }).detach();
    }

    void UnlinkRemoteAsync() {
        auto cfg = getCfg_();
        std::string devToken = UnprotectDeviceToken(cfg);
        if (devToken.empty()) return;
        std::thread([devToken]() mutable {
            json::Object body;
            body["op"] = "unlink";
            cloud::PostJson("/functions/v1/device-sync", body, "", devToken);
            SecureZeroMemory(devToken.data(), devToken.size());
        }).detach();
    }

    bool UploadRecoveryCode(const model::ShieldConfig& cfg,
                            const std::string& plainFormattedCode,
                            std::string& outError) {
        std::string devToken = UnprotectDeviceToken(cfg);
        if (devToken.empty()) {
            outError = "الجهاز غير متصل بحساب قَيد.";
            return false;
        }
        json::Object body;
        body["op"] = "store_recovery_code";
        body["recoveryCode"] = plainFormattedCode;
        auto resp = cloud::PostJson("/functions/v1/device-sync", body, "", devToken);
        SecureZeroMemory(devToken.data(), devToken.size());
        if (!resp.IsSuccess()) {
            outError = resp.error.empty() ? "تعذّر رفع رمز الطوارئ إلى تطبيق الشريك." : resp.error;
            return false;
        }
        return true;
    }

    void EnqueueAlert(const std::string& severity,
                      const std::string& category,
                      const std::string& title,
                      const std::string& bodyText) {
        auto cfg = getCfg_();
        if (cfg.accountability.partnerLinkStatus != "active") return;
        std::string devToken = UnprotectDeviceToken(cfg);
        if (devToken.empty()) return;
        std::thread([devToken, severity, category, title, bodyText]() mutable {
            json::Object body;
            body["severity"] = severity;
            body["category"] = category;
            body["title"] = title;
            body["body"] = bodyText;
            cloud::PostJson("/functions/v1/alert-send", body, "", devToken);
            SecureZeroMemory(devToken.data(), devToken.size());
        }).detach();
    }

    void PerformSyncOnce() {
        auto cfg = getCfg_();
        if (cfg.accountability.deviceTokenEncB64.empty()) {
            lastSyncOk_.store(false);
            return;
        }
        if (!supabase_cfg::IsSupabaseConfigured()) {
            lastSyncOk_.store(false);
            return;
        }

        std::string devToken = UnprotectDeviceToken(cfg);
        if (devToken.empty()) return;

        // Flush any queued alert from offline Recovery Code consumption first!
        if (cfg.accountability.pendingRecoveryConsumedAlert) {
            json::Object recAlert;
            recAlert["op"] = "recovery_consumed_alert";
            auto ar = cloud::PostJson("/functions/v1/device-sync", recAlert, "", devToken);
            if (ar.IsSuccess()) {
                auto latest = getCfg_();
                latest.accountability.pendingRecoveryConsumedAlert = false;
                updateCfg_(latest, true);
            }
        }

        json::Object body;
        body["op"] = "sync";
        auto resp = cloud::PostJson("/functions/v1/device-sync", body, "", devToken);
        if (!resp.IsSuccess()) {
            SecureZeroMemory(devToken.data(), devToken.size());
            lastSyncOk_.store(false);
            return;
        }

        lastSyncOk_.store(true);
        lastSyncEpoch_.store(accountability::AccountabilityManager::NowEpochSec());

        json::Value doc;
        if (!json::Parse(resp.body, doc) || !doc.IsObject() || !doc.Get("ok").AsBool(false)) {
            SecureZeroMemory(devToken.data(), devToken.size());
            return;
        }

        bool needConfigSave = false;
        bool needRecoveryUpload = false;
        auto updatedCfg = getCfg_();

        const auto& linkVal = doc.Get("link");
        if (linkVal.IsObject()) {
            std::string newStatus = linkVal.Get("status").AsString("none");
            std::string newLinkId = linkVal.Get("id").AsString();
            std::string newEmail = linkVal.Get("partnerEmail").AsString();
            std::string newName = linkVal.Get("partnerName").AsString();
            std::string newPub = linkVal.Get("partnerSignPubKeyXYHex").AsString();
            std::string newKeyId = linkVal.Get("partnerKeyId").AsString();

            std::string oldStatus = updatedCfg.accountability.partnerLinkStatus;
            std::string oldKeyId = updatedCfg.accountability.partnerKeyId;

            if (newStatus == "active") {
                if (oldStatus != "active" && updatedCfg.accountability.mode == "mobile_app") {
                    acc_.PushDecisionEvent({
                        "", "LINK_ACCEPTED", "ربط شريك الأمان", "linked",
                        "قبل شريك الأمان (" + newEmail + ") طلب الربط — تم تفعيل القفل ✓"
                    });
                    eventLog_.Record("partner", "قبول ربط شريك الأمان", newEmail);
                    if (updatedCfg.accountability.recoveryCodeHashHex.empty()) {
                        needRecoveryUpload = true;
                    }
                } else if (!oldKeyId.empty() && !newKeyId.empty() && oldKeyId != newKeyId) {
                    // Immediate partner phone key rotation (per user decision!)
                    acc_.PushDecisionEvent({
                        "", "KEY_ROTATED", "تحديث هاتف شريك الأمان", "key_rotated",
                        "تم نقل صلاحية شريك الأمان إلى هاتف جديد فوراً وإيقاف الهاتف القديم."
                    });
                    eventLog_.Record("partner", "تحديث مفتاح هاتف شريك الأمان", newKeyId);
                }
                if (updatedCfg.accountability.partnerLinkStatus != "active" ||
                    updatedCfg.accountability.partnerLinkId != newLinkId ||
                    updatedCfg.accountability.partnerSignPubKeyHex != newPub ||
                    updatedCfg.accountability.partnerKeyId != newKeyId ||
                    updatedCfg.accountability.partnerAccountEmail != newEmail ||
                    (updatedCfg.accountability.mode == "mobile_app" &&
                     (!updatedCfg.protectionEnabled || !updatedCfg.strictTamperLock))) {
                    updatedCfg.accountability.partnerLinkStatus = "active";
                    updatedCfg.accountability.partnerLinkId = newLinkId;
                    updatedCfg.accountability.partnerAccountEmail = newEmail;
                    if (!newName.empty()) updatedCfg.accountability.partnerName = newName;
                    updatedCfg.accountability.partnerSignPubKeyHex = newPub;
                    updatedCfg.accountability.partnerKeyId = newKeyId;
                    if (updatedCfg.accountability.mode == "mobile_app") {
                        updatedCfg.protectionEnabled = true;
                        updatedCfg.strictTamperLock = true;
                    }
                    needConfigSave = true;
                }
            } else if (newStatus == "revoked" || newStatus == "rejected" || newStatus == "expired") {
                if (oldStatus == "active" || oldStatus == "pending") {
                    updatedCfg.accountability.partnerLinkStatus = newStatus;
                    if (newStatus == "revoked") {
                        updatedCfg.accountability.partnerSignPubKeyHex.clear();
                        updatedCfg.accountability.partnerKeyId.clear();
                        acc_.PushDecisionEvent({
                            "", "LINK_REVOKED", "إلغاء ربط الشريك", "unlinked",
                            "تم فك ارتباط شريك الأمان بهذا الجهاز."
                        });
                    }
                    needConfigSave = true;
                }
            }
        }

        std::string plainRecoveryToUpload;
        if (needRecoveryUpload) {
            plainRecoveryToUpload = accountability::AccountabilityManager::AssignNewRecoveryCode(updatedCfg.accountability);
            needConfigSave = true;
        }
        if (needConfigSave) {
            updateCfg_(updatedCfg, true);
        }
        if (needRecoveryUpload && !plainRecoveryToUpload.empty()) {
            std::string recErr;
            bool upOk = UploadRecoveryCode(updatedCfg, plainRecoveryToUpload, recErr);
            SecureZeroMemory(plainRecoveryToUpload.data(), plainRecoveryToUpload.size());
            if (!upOk) {
                // Retry on next sync by clearing hash only if upload failed before partner ever saw it
                auto rollback = getCfg_();
                rollback.accountability.recoveryCodeSaltHex.clear();
                rollback.accountability.recoveryCodeHashHex.clear();
                updateCfg_(rollback, true);
            }
        }

        // Process unconsumed signed decisions (approved NEVER expire before consumption!)
        const auto& decisions = doc.Get("decisions");
        if (decisions.IsArray()) {
            auto curCfg = getCfg_();
            for (const auto& item : decisions.AsArray()) {
                if (!item.IsObject()) continue;
                accountability::RemoteDecision dec;
                dec.remoteRequestUuid = item.Get("remoteRequestUuid").AsString();
                dec.requestCode = item.Get("requestCode").AsString();
                dec.actionType = item.Get("actionType").AsString();
                dec.targetSha256 = item.Get("targetSha256").AsString();
                dec.status = item.Get("status").AsString();
                dec.signatureP1363B64 = item.Get("signatureP1363B64").AsString();
                dec.partnerKeyId = item.Get("partnerKeyId").AsString();
                dec.decidedAt = static_cast<uint64_t>(item.Get("decidedAt").AsInt(0));

                if (dec.requestCode.empty()) continue;

                accountability::PendingChallenge ch;
                std::string verifyErr;
                if (!acc_.ConsumeRemoteDecision(curCfg.accountability, dec, ch, verifyErr)) {
                    // If already absent locally, avoid stuck loop only for expired/denied
                    if (dec.status == "expired") {
                        SendMarkConsumed(devToken, dec.requestCode);
                    } else if (verifyErr.find("signature") != std::string::npos ||
                               verifyErr.find("mismatch") != std::string::npos) {
                        uint64_t nowEp = accountability::AccountabilityManager::NowEpochSec();
                        auto& lastWarn = lastSigWarnEpoch_[dec.requestCode];
                        if (lastWarn == 0 || nowEp >= lastWarn + 300ULL) {
                            lastWarn = nowEp;
                            eventLog_.Record("tamper", "رفض توقيع رقمي غير صالح لقرار شريك الأمان",
                                             dec.requestCode + " (" + verifyErr + ")");
                        }
                    }
                    continue;
                }

                if (dec.status == "approved") {
                    std::string execErr;
                    bool applied = onApproved_ ? onApproved_(ch, execErr) : false;
                    SendMarkConsumed(devToken, dec.requestCode);
                    acc_.PushDecisionEvent({
                        ch.requestId, ch.action, ch.detail, "approved",
                        applied ? ("وافق شريك الأمان وتم تنفيذ: " + ch.detail)
                                : ("وافق شريك الأمان لكن تعذّر التنفيذ: " + execErr)
                    });
                    eventLog_.Record("partner", "موافقة شريك الأمان وتنفيذ الإجراء", ch.detail);
                } else if (dec.status == "denied") {
                    SendMarkConsumed(devToken, dec.requestCode);
                    acc_.PushDecisionEvent({
                        ch.requestId, ch.action, ch.detail, "denied",
                        "رفض شريك الأمان الطلب: " + ch.detail
                    });
                    eventLog_.Record("partner", "رفض شريك الأمان الطلب", ch.detail);
                } else if (dec.status == "expired") {
                    SendMarkConsumed(devToken, dec.requestCode);
                    acc_.PushDecisionEvent({
                        ch.requestId, ch.action, ch.detail, "expired",
                        "انتهت مهلة انتظار الطلب (24 ساعة): " + ch.detail
                    });
                }
            }
        }

        SecureZeroMemory(devToken.data(), devToken.size());
    }

private:
    accountability::AccountabilityManager& acc_;
    events::EventLog& eventLog_;
    ConfigGetter getCfg_;
    ConfigUpdater updateCfg_;
    ApprovedActionExecutor onApproved_;

    std::atomic<bool> running_{ false };
    std::atomic<bool> lastSyncOk_{ false };
    std::atomic<uint64_t> lastSyncEpoch_{ 0 };
    std::thread worker_;
    std::mutex cvMu_;
    std::condition_variable cv_;
    bool wakeRequested_ = false;
    std::unordered_map<std::string, uint64_t> lastSigWarnEpoch_;

    static void SendMarkConsumed(const std::string& devToken, const std::string& requestCode) {
        json::Object body;
        body["op"] = "mark_consumed";
        body["requestCode"] = requestCode;
        cloud::PostJson("/functions/v1/device-sync", body, "", devToken);
    }

    void SyncLoop() {
        while (running_.load()) {
            PerformSyncOnce();

            auto cfg = getCfg_();
            bool fast = acc_.HasPendingMobileChallenge() ||
                        cfg.accountability.partnerLinkStatus == "pending";
            auto waitDur = fast ? std::chrono::seconds(3) : std::chrono::seconds(60);

            std::unique_lock lk(cvMu_);
            cv_.wait_for(lk, waitDur, [this]() { return !running_.load() || wakeRequested_; });
            wakeRequested_ = false;
        }
    }
};

} // namespace qayd::partner_sync
