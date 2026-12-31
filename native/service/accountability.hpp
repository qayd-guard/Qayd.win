#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <winhttp.h>

#include "../common/acl_guard.hpp"
#include "../common/config_model.hpp"
#include "../common/json_lite.hpp"
#include "../common/win_crypto.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <fstream>
#include <functional>
#include <mutex>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

namespace qayd::accountability {

struct PendingChallenge {
    std::string requestId;
    std::string remoteRequestUuid;
    std::string action;
    std::string detail;
    std::string targetJson;     // Serialized payload for single-purpose scoped execution
    std::string targetSha256;   // Lowercase 64-hex SHA-256(targetJson)
    std::string mode;           // "mobile_app" | "partner_pin" | "time_delay"
    uint64_t createdEpoch = 0;
    uint64_t expiryEpoch = 0;   // Only for unanswered pending request (24h); approved NEVER expires!
    uint64_t readyAfterTickMs = 0; // Monotonic guard for TimeDelay against clock rollback
    uint64_t readyAtEpoch = 0;     // Wall/network UTC backup across reboots
    std::string expectedCodeSaltHex;
    std::string expectedCodeHashHex;
};

struct RemoteDecision {
    std::string remoteRequestUuid;
    std::string requestCode;
    std::string actionType;
    std::string targetSha256;
    std::string status;         // "approved" | "denied" | "expired"
    std::string signatureP1363B64;
    std::string partnerKeyId;
    uint64_t decidedAt = 0;
};

struct DecisionEvent {
    std::string requestId;
    std::string action;
    std::string label;
    std::string status;         // "approved" | "denied" | "expired" | "linked" | "unlinked" | "key_rotated"
    std::string message;
};

struct ActiveUnlockSession {
    std::string sessionToken;
    std::string allowedAction; // "*" for settings edit, "UNINSTALL" for uninstall
    uint64_t expiresTickMs = 0;
};

class AccountabilityManager {
public:
    static constexpr wchar_t kPendingPath[] = L"C:\\ProgramData\\Qayd\\pending_unlock.json";
    static constexpr int kMaxFailedAttempts = 5;
    static constexpr uint64_t kLockoutSeconds = 900ULL; // 15 minutes

    using BruteForceCallback = std::function<void(const std::string& detail)>;

    struct ChallengeResult {
        bool ok = false;
        bool alreadyPending = false;
        std::string requestId;
        std::string targetSha256;
        uint64_t readyDelaySeconds = 0;
        std::string message;
    };

    void SetBruteForceCallback(BruteForceCallback cb) { onBruteForce_ = std::move(cb); }

    static uint64_t NowEpochSec() {
        return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
    }

    static uint64_t NowTickMs() {
        return GetTickCount64();
    }

    static std::string Sha256HexLower(const std::string& input) {
        return crypto::ToHex(crypto::Sha256(input.data(), input.size()));
    }

    static std::string ToUpperAsciiCopy(std::string s) {
        for (char& c : s) {
            c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        }
        return s;
    }

    // Must match Supabase Edge Functions & Android Kotlin byte-for-byte!
    // deviceCode & requestCode are ALWAYS uppercased because Supabase device-register normalizes device_code to uppercase.
    // Approved decisions NEVER expire before first consumption (no apply_expires_at field).
    static std::string BuildCanonicalDecisionPayload(const std::string& requestCode,
                                                     const std::string& deviceCode,
                                                     const std::string& actionType,
                                                     const std::string& targetSha256Lower,
                                                     const std::string& decision,
                                                     uint64_t decidedAt) {
        return "v1|" + ToUpperAsciiCopy(requestCode) + "|" + ToUpperAsciiCopy(deviceCode) + "|" + actionType + "|" +
               model::ToLowerAscii(targetSha256Lower) + "|" + decision + "|" +
               std::to_string(decidedAt);
    }

    static bool VerifyDecisionSignature(const std::string& pubKeyXYHex,
                                        const std::string& canonicalPayload,
                                        const std::string& sigP1363B64) {
        auto keyBytes = crypto::HexDecode(pubKeyXYHex);
        if (keyBytes.size() != 64) return false;
        std::array<uint8_t, 64> pubXY{};
        std::copy(keyBytes.begin(), keyBytes.end(), pubXY.begin());
        return crypto::VerifyEcdsaP256Signature(
            canonicalPayload.data(), canonicalPayload.size(), sigP1363B64, pubXY);
    }

    static uint64_t FetchTrustedNetworkEpochSec() {
        HINTERNET hSession = WinHttpOpen(L"QaydTimeCheck/3.0",
                                         WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                         WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        if (!hSession) return 0;
        WinHttpSetTimeouts(hSession, 3000, 3000, 3000, 3000);
        uint64_t netEpoch = 0;
        HINTERNET hConn = WinHttpConnect(hSession, L"api.github.com", INTERNET_DEFAULT_HTTPS_PORT, 0);
        if (hConn) {
            HINTERNET hReq = WinHttpOpenRequest(hConn, L"HEAD", L"/", nullptr,
                                                WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
            if (hReq) {
                if (WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0, nullptr, 0, 0, 0) &&
                    WinHttpReceiveResponse(hReq, nullptr)) {
                    SYSTEMTIME st{};
                    DWORD sz = sizeof(st);
                    if (WinHttpQueryHeaders(hReq, WINHTTP_QUERY_DATE | WINHTTP_QUERY_FLAG_SYSTEMTIME,
                                            WINHTTP_HEADER_NAME_BY_INDEX, &st, &sz, WINHTTP_NO_HEADER_INDEX)) {
                        FILETIME ft{};
                        if (SystemTimeToFileTime(&st, &ft)) {
                            ULARGE_INTEGER uli{};
                            uli.LowPart = ft.dwLowDateTime;
                            uli.HighPart = ft.dwHighDateTime;
                            if (uli.QuadPart >= 116444736000000000ULL) {
                                netEpoch = (uli.QuadPart - 116444736000000000ULL) / 10000000ULL;
                            }
                        }
                    }
                }
                WinHttpCloseHandle(hReq);
            }
            WinHttpCloseHandle(hConn);
        }
        WinHttpCloseHandle(hSession);
        return netEpoch;
    }

    static uint64_t EffectiveNowEpochSec() {
        uint64_t localEp = NowEpochSec();
        uint64_t netEp = FetchTrustedNetworkEpochSec();
        return (netEp > 0) ? netEp : localEp;
    }

    static std::string HashSecretWithSalt(const std::string& saltHex, const std::string& secret) {
        std::string combined = saltHex + ":" + secret;
        return crypto::ToHex(crypto::Sha256(combined.data(), combined.size()));
    }

    static std::string HashPartnerPin(const std::string& saltHex, const std::string& pin) {
        return HashSecretWithSalt(saltHex, pin);
    }

    static bool VerifyPartnerPin(const model::AccountabilityConfig& acc, const std::string& pin) {
        if (acc.partnerPinSaltHex.empty() || acc.partnerPinHashHex.empty() || pin.empty()) return false;
        std::string computed = HashPartnerPin(acc.partnerPinSaltHex, pin);
        return crypto::ConstantTimeEquals(computed, acc.partnerPinHashHex);
    }

    void PushDecisionEvent(DecisionEvent ev) {
        std::lock_guard lk(eventsMu_);
        decisionEvents_.push_back(std::move(ev));
        if (decisionEvents_.size() > 30) {
            decisionEvents_.erase(decisionEvents_.begin());
        }
    }

    json::Array DrainDecisionEvents() {
        std::lock_guard lk(eventsMu_);
        json::Array arr;
        for (const auto& ev : decisionEvents_) {
            json::Object o;
            o["requestId"] = ev.requestId;
            o["action"] = ev.action;
            o["label"] = ev.label;
            o["status"] = ev.status;
            o["message"] = ev.message;
            arr.emplace_back(std::move(o));
        }
        decisionEvents_.clear();
        return arr;
    }

    bool HasPendingMobileChallenge() {
        std::lock_guard lk(mu_);
        for (const auto& [id, ch] : challenges_) {
            if (ch.mode == "mobile_app") return true;
        }
        return false;
    }

    void PersistPendingChallenges(const wchar_t* pathOverride = nullptr) {
        const wchar_t* path = pathOverride ? pathOverride : kPendingPath;
        json::Object root;
        uint64_t nowEp = NowEpochSec();
        uint64_t nowTick = NowTickMs();

        int64_t lockRem = (lockoutUntilTickMs_ > nowTick)
                              ? static_cast<int64_t>((lockoutUntilTickMs_ - nowTick) / 1000ULL)
                              : 0;
        root["failedAttempts"] = failedAttempts_;
        root["lockoutUntilEpoch"] = (lockRem > 0) ? static_cast<int64_t>(nowEp) + lockRem : 0;

        json::Array arr;
        for (const auto& [id, ch] : challenges_) {
            json::Object o;
            o["requestId"] = ch.requestId;
            o["remoteRequestUuid"] = ch.remoteRequestUuid;
            o["action"] = ch.action;
            o["detail"] = ch.detail;
            o["targetJson"] = ch.targetJson;
            o["targetSha256"] = ch.targetSha256;
            o["mode"] = ch.mode;
            o["createdEpoch"] = static_cast<int64_t>(ch.createdEpoch);
            o["expiryEpoch"] = static_cast<int64_t>(ch.expiryEpoch);
            int64_t remSec = (ch.readyAfterTickMs > nowTick)
                                 ? static_cast<int64_t>((ch.readyAfterTickMs - nowTick) / 1000ULL)
                                 : 0;
            o["readyAtEpoch"] = static_cast<int64_t>(ch.readyAtEpoch > 0 ? ch.readyAtEpoch : (nowEp + remSec));
            o["expectedCodeSaltHex"] = ch.expectedCodeSaltHex;
            o["expectedCodeHashHex"] = ch.expectedCodeHashHex;
            arr.emplace_back(std::move(o));
        }
        root["challenges"] = json::Value(std::move(arr));

        std::wstring tmpPath = std::wstring(path) + L".tmp";
        {
            std::ofstream ofs(tmpPath.c_str(), std::ios::binary | std::ios::trunc);
            if (!ofs.is_open()) return;
            ofs << json::Dump(json::Value(std::move(root)), 2);
            ofs.flush();
        }
        MoveFileExW(tmpPath.c_str(), path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
        if (!pathOverride) {
            acl::LockNtfsPath(path, false);
        }
    }

    void LoadPendingChallenges(const wchar_t* pathOverride = nullptr) {
        const wchar_t* path = pathOverride ? pathOverride : kPendingPath;
        std::ifstream ifs(path, std::ios::binary);
        if (!ifs.is_open()) return;
        std::ostringstream oss;
        oss << ifs.rdbuf();
        json::Value doc;
        if (!json::Parse(oss.str(), doc)) return;

        uint64_t nowEp = EffectiveNowEpochSec();
        uint64_t nowTick = NowTickMs();
        std::lock_guard lk(mu_);
        challenges_.clear();

        const json::Value* arrVal = nullptr;
        if (doc.IsObject()) {
            failedAttempts_ = static_cast<int>(doc.Get("failedAttempts").AsInt(0));
            uint64_t lockEp = static_cast<uint64_t>(doc.Get("lockoutUntilEpoch").AsInt(0));
            lockoutUntilTickMs_ = (lockEp > nowEp) ? (nowTick + (lockEp - nowEp) * 1000ULL) : 0;
            arrVal = &doc.Get("challenges");
        } else if (doc.IsArray()) {
            arrVal = &doc;
        }
        if (!arrVal || !arrVal->IsArray()) return;

        for (const auto& item : arrVal->AsArray()) {
            if (!item.IsObject()) continue;
            PendingChallenge ch;
            ch.requestId = item.Get("requestId").AsString();
            ch.remoteRequestUuid = item.Get("remoteRequestUuid").AsString();
            ch.action = item.Get("action").AsString();
            ch.detail = item.Get("detail").AsString();
            ch.targetJson = item.Get("targetJson").AsString();
            ch.targetSha256 = item.Get("targetSha256").AsString();
            ch.mode = item.Get("mode").AsString("mobile_app");
            ch.createdEpoch = static_cast<uint64_t>(item.Get("createdEpoch").AsInt(0));
            ch.expiryEpoch = static_cast<uint64_t>(item.Get("expiryEpoch").AsInt(0));
            ch.readyAtEpoch = static_cast<uint64_t>(item.Get("readyAtEpoch").AsInt(0));
            ch.readyAfterTickMs = (ch.readyAtEpoch > nowEp) ? (nowTick + (ch.readyAtEpoch - nowEp) * 1000ULL) : nowTick;
            ch.expectedCodeSaltHex = item.Get("expectedCodeSaltHex").AsString();
            ch.expectedCodeHashHex = item.Get("expectedCodeHashHex").AsString();
            if (!ch.requestId.empty()) challenges_[ch.requestId] = ch;
        }
    }

    json::Array GetPendingList() {
        std::lock_guard lk(mu_);
        json::Array arr;
        uint64_t nowTick = NowTickMs();
        for (const auto& [id, ch] : challenges_) {
            json::Object o;
            o["requestId"] = ch.requestId;
            o["action"] = ch.action;
            o["detail"] = ch.detail;
            o["targetJson"] = ch.targetJson;
            o["targetSha256"] = ch.targetSha256;
            o["mode"] = ch.mode;
            int64_t rem = (ch.readyAfterTickMs > nowTick)
                              ? static_cast<int64_t>((ch.readyAfterTickMs - nowTick) / 1000ULL)
                              : 0;
            o["remainingSeconds"] = rem;
            o["createdEpoch"] = static_cast<int64_t>(ch.createdEpoch);
            arr.emplace_back(std::move(o));
        }
        return arr;
    }

    bool FindExistingPending(const std::string& action,
                             const std::string& targetSha256Lower,
                             PendingChallenge& outChallenge) {
        std::lock_guard lk(mu_);
        std::string wantHash = model::ToLowerAscii(targetSha256Lower);
        for (const auto& [id, ch] : challenges_) {
            if (ch.action == action && model::ToLowerAscii(ch.targetSha256) == wantHash) {
                outChallenge = ch;
                return true;
            }
        }
        return false;
    }

    bool CancelChallenge(const std::string& requestId, std::string* outMode = nullptr) {
        if (requestId.empty()) return false;
        std::lock_guard lk(mu_);
        auto it = challenges_.find(requestId);
        if (it == challenges_.end()) return false;
        if (outMode) *outMode = it->second.mode;
        challenges_.erase(it);
        PersistPendingChallenges();
        return true;
    }

    static std::string GenerateRequestId() {
        std::string reqId = crypto::ToHex(crypto::RandomBytes(4));
        for (char& c : reqId) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        return reqId;
    }

    void RegisterMobileChallenge(const PendingChallenge& ch, bool skipPersistForTest = false) {
        std::lock_guard lk(mu_);
        challenges_[ch.requestId] = ch;
        if (!skipPersistForTest) PersistPendingChallenges();
    }

    // Verifies an incoming signed decision from Supabase against the local pending challenge.
    // Approved decisions NEVER expire before consumption (single-use only!).
    bool ConsumeRemoteDecision(const model::AccountabilityConfig& acc,
                               const RemoteDecision& dec,
                               PendingChallenge& outChallenge,
                               std::string& outError,
                               bool skipPersistForTest = false) {
        std::lock_guard lk(mu_);
        auto it = challenges_.find(dec.requestCode);
        if (it == challenges_.end()) {
            outError = "Unknown or already consumed requestCode";
            return false;
        }
        const PendingChallenge& ch = it->second;
        if (dec.status == "expired") {
            outChallenge = ch;
            challenges_.erase(it);
            if (!skipPersistForTest) PersistPendingChallenges();
            return true;
        }
        if (dec.status != "approved" && dec.status != "denied") {
            outError = "Invalid decision status";
            return false;
        }
        if (dec.actionType != ch.action) {
            outError = "Action mismatch";
            return false;
        }
        if (model::ToLowerAscii(dec.targetSha256) != model::ToLowerAscii(ch.targetSha256)) {
            outError = "Target hash mismatch";
            return false;
        }
        if (acc.partnerSignPubKeyHex.size() != 128) {
            outError = "Missing partner public key";
            return false;
        }
        std::string canonical = BuildCanonicalDecisionPayload(
            dec.requestCode, acc.deviceId, dec.actionType, dec.targetSha256,
            dec.status, dec.decidedAt);
        if (!VerifyDecisionSignature(acc.partnerSignPubKeyHex, canonical, dec.signatureP1363B64)) {
            outError = "ECDSA P-256 signature verification failed";
            return false;
        }

        failedAttempts_ = 0;
        lockoutUntilTickMs_ = 0;
        outChallenge = ch;
        challenges_.erase(it);
        if (!skipPersistForTest) PersistPendingChallenges();
        return true;
    }

    ChallengeResult CreateChallenge(const model::ShieldConfig& cfg,
                                    const std::string& action,
                                    const std::string& detail,
                                    const std::string& targetJson = "",
                                    bool skipPersistForTest = false) {
        ChallengeResult res;
        std::string mode = cfg.accountability.mode;
        if (mode == "none" || !cfg.strictTamperLock) {
            std::lock_guard lk(mu_);
            ActiveUnlockSession sess;
            sess.sessionToken = crypto::ToHex(crypto::RandomBytes(16));
            sess.allowedAction = action;
            sess.expiresTickMs = NowTickMs() + 10 * 60 * 1000ULL;
            sessions_[sess.sessionToken] = sess;
            res.ok = true;
            res.requestId = "AUTO:" + sess.sessionToken;
            res.message = "الحماية مفتوحة حالياً.";
            return res;
        }

        std::string normalizedTarget = targetJson.empty() ? "{}" : targetJson;
        std::string targetHash = Sha256HexLower(normalizedTarget);

        // Deduplicate: never create a second pending challenge for the exact same action & target!
        {
            PendingChallenge existing;
            if (FindExistingPending(action, targetHash, existing)) {
                res.ok = false;
                res.alreadyPending = true;
                res.requestId = existing.requestId;
                res.targetSha256 = existing.targetSha256;
                res.message = "يوجد طلب معلّق بالفعل لهذا الإجراء — يمكنك إلغاؤه من علامة X بجانبه أو من الطلبات المعلّقة.";
                return res;
            }
        }

        if (mode == "partner_pin") {
            if (cfg.accountability.partnerPinHashHex.empty()) {
                res.message = "لم يتم تعيين رمز شريك الأمان بعد.";
                return res;
            }
            std::string reqId = GenerateRequestId();
            PendingChallenge ch;
            ch.requestId = reqId;
            ch.action = action;
            ch.detail = detail;
            ch.targetJson = normalizedTarget;
            ch.targetSha256 = targetHash;
            ch.mode = "partner_pin";
            ch.createdEpoch = NowEpochSec();
            ch.expiryEpoch = ch.createdEpoch + 3600;
            ch.readyAfterTickMs = NowTickMs();
            ch.readyAtEpoch = ch.createdEpoch;
            {
                std::lock_guard lk(mu_);
                challenges_[reqId] = ch;
                if (!skipPersistForTest) PersistPendingChallenges();
            }
            res.ok = true;
            res.requestId = reqId;
            res.targetSha256 = targetHash;
            res.readyDelaySeconds = 0;
            res.message = "أدخل الرمز السري الخاص بشريك الأمان لإتمام الطلب.";
            return res;
        }

        if (mode == "time_delay") {
            std::string reqId = GenerateRequestId();
            uint64_t nowEp = EffectiveNowEpochSec();
            uint64_t delaySec = static_cast<uint64_t>(std::max(1, cfg.accountability.timeDelayMinutes)) * 60ULL;
            PendingChallenge ch;
            ch.requestId = reqId;
            ch.action = action;
            ch.detail = detail;
            ch.targetJson = normalizedTarget;
            ch.targetSha256 = targetHash;
            ch.mode = "time_delay";
            ch.createdEpoch = nowEp;
            ch.expiryEpoch = 0; // Time delay challenge stays valid until consumed once ready
            ch.readyAtEpoch = nowEp + delaySec;
            ch.readyAfterTickMs = NowTickMs() + delaySec * 1000ULL;
            {
                std::lock_guard lk(mu_);
                challenges_[reqId] = ch;
                if (!skipPersistForTest) PersistPendingChallenges();
            }
            res.ok = true;
            res.requestId = reqId;
            res.targetSha256 = targetHash;
            res.readyDelaySeconds = delaySec;
            res.message = "بدأ مؤقت التهدئة. يرجى الانتظار حتى انتهاء المهلة.";
            return res;
        }

        // mode == "mobile_app" (actual network dispatch happens via PartnerSyncManager in PipeServer)
        res.message = "استخدم مسار تطبيق قَيد للجوال لإرسال هذا الطلب.";
        return res;
    }

    void RecordFailedAttemptLocked(std::string& outError, bool skipSleep = false) {
        if (!skipSleep) Sleep(300);
        ++failedAttempts_;
        if (failedAttempts_ >= kMaxFailedAttempts) {
            failedAttempts_ = 0;
            lockoutUntilTickMs_ = NowTickMs() + kLockoutSeconds * 1000ULL;
            PersistPendingChallenges();
            outError = "تم إدخال الرمز بشكل خاطئ 5 مرات — تم قفل التحقق مؤقتاً لمدة 15 دقيقة وتنبيه شريك الأمان.";
            if (onBruteForce_) {
                onBruteForce_("تم رصد 5 محاولات خاطئة متتالية لإدخال رمز شريك الأمان — قُفل التحقق لمدة 15 دقيقة.");
            }
        } else {
            PersistPendingChallenges();
            int left = kMaxFailedAttempts - failedAttempts_;
            outError = "الرمز غير صحيح. المحاولات المتبقية قبل القفل المؤقت: " + std::to_string(left);
        }
    }

    bool CheckLockoutLocked(std::string& outError) {
        uint64_t nowTick = NowTickMs();
        if (lockoutUntilTickMs_ > nowTick) {
            uint64_t rem = (lockoutUntilTickMs_ - nowTick) / 1000ULL;
            outError = "التحقق مقفل مؤقتاً بسبب محاولات خاطئة متكررة — المتبقي: " +
                       std::to_string(rem / 60) + " د " + std::to_string(rem % 60) + " ث.";
            return true;
        }
        return false;
    }

    bool VerifyAndConsumeChallenge(const model::AccountabilityConfig& acc,
                                   const std::string& requestId,
                                   const std::string& suppliedCode,
                                   PendingChallenge& outChallenge,
                                   std::string& outError,
                                   bool skipSleepForTest = false) {
        std::lock_guard lk(mu_);
        if (CheckLockoutLocked(outError)) return false;

        auto it = challenges_.find(requestId);
        if (it == challenges_.end()) {
            outError = "رقم الطلب غير موجود أو منتهي الصلاحية.";
            return false;
        }

        const PendingChallenge& ch = it->second;
        uint64_t nowTick = NowTickMs();
        uint64_t nowEp = EffectiveNowEpochSec();

        if (ch.mode == "mobile_app" || acc.mode == "mobile_app") {
            outError = "هذا الطلب ينتظر قرار شريك الأمان (سماح / رفض) داخل تطبيق قَيد على الجوال.";
            return false;
        }

        if (acc.mode == "partner_pin") {
            if (!VerifyPartnerPin(acc, suppliedCode)) {
                RecordFailedAttemptLocked(outError, skipSleepForTest);
                return false;
            }
        } else if (acc.mode == "time_delay") {
            if (nowTick < ch.readyAfterTickMs || (ch.readyAtEpoch > 0 && nowEp < ch.readyAtEpoch)) {
                uint64_t remTick = (ch.readyAfterTickMs > nowTick) ? ((ch.readyAfterTickMs - nowTick) / 1000ULL) : 0;
                uint64_t remEp = (ch.readyAtEpoch > nowEp) ? (ch.readyAtEpoch - nowEp) : 0;
                uint64_t rem = std::max(remTick, remEp);
                outError = "مؤقت التهدئة ما زال جارياً (" + std::to_string(rem) + " ثانية متبقية).";
                return false;
            }
        }

        failedAttempts_ = 0;
        lockoutUntilTickMs_ = 0;
        outChallenge = ch;
        challenges_.erase(it);
        PersistPendingChallenges();
        return true;
    }

    bool VerifyChallengeAndIssueSession(const model::AccountabilityConfig& acc,
                                        const std::string& requestId,
                                        const std::string& suppliedCode,
                                        std::string& outSessionToken,
                                        std::string& outError) {
        PendingChallenge ch;
        if (!VerifyAndConsumeChallenge(acc, requestId, suppliedCode, ch, outError)) {
            return false;
        }
        std::lock_guard lk(mu_);
        ActiveUnlockSession sess;
        sess.sessionToken = crypto::ToHex(crypto::RandomBytes(16));
        sess.allowedAction = (acc.mode == "partner_pin") ? "*" : ch.action;
        sess.expiresTickMs = NowTickMs() + 10 * 60 * 1000ULL;
        sessions_[sess.sessionToken] = sess;
        outSessionToken = sess.sessionToken;
        return true;
    }

    bool ValidateSession(const std::string& token, const std::string& requiredAction) {
        std::lock_guard lk(mu_);
        auto it = sessions_.find(token);
        if (it == sessions_.end()) return false;
        if (NowTickMs() > it->second.expiresTickMs) {
            sessions_.erase(it);
            return false;
        }
        if (it->second.allowedAction == "*" || it->second.allowedAction == requiredAction) {
            return true;
        }
        if (requiredAction != "UNINSTALL" && it->second.allowedAction == "UNLOCK_SETTINGS") {
            return true;
        }
        return false;
    }

    static std::string NormalizeCodeInput(const std::string& raw) {
        std::string out;
        for (char c : raw) {
            if (c == '-' || c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
            out.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
        }
        return out;
    }

    static std::string GenerateFormattedRecoveryCode() {
        std::string b32 = crypto::ToBase32(crypto::RandomBytes(10));
        if (b32.size() > 16) b32.resize(16);
        std::string out;
        for (size_t i = 0; i < b32.size(); ++i) {
            if (i > 0 && (i % 4) == 0) out.push_back('-');
            out.push_back(b32[i]);
        }
        return out;
    }

    static std::string AssignNewRecoveryCode(model::AccountabilityConfig& acc) {
        std::string formatted = GenerateFormattedRecoveryCode();
        std::string clean = NormalizeCodeInput(formatted);
        acc.recoveryCodeSaltHex = crypto::ToHex(crypto::RandomBytes(16));
        acc.recoveryCodeHashHex = HashSecretWithSalt(acc.recoveryCodeSaltHex, clean);
        return formatted;
    }

    bool VerifyRecoveryCode(model::AccountabilityConfig& acc,
                            const std::string& suppliedCode,
                            std::string& outError,
                            bool skipSleepForTest = false) {
        std::lock_guard lk(mu_);
        if (CheckLockoutLocked(outError)) return false;
        if (acc.recoveryCodeSaltHex.empty() || acc.recoveryCodeHashHex.empty()) {
            outError = "لا يوجد رمز طوارئ مفعّل حالياً.";
            return false;
        }
        std::string clean = NormalizeCodeInput(suppliedCode);
        std::string computed = HashSecretWithSalt(acc.recoveryCodeSaltHex, clean);
        if (!crypto::ConstantTimeEquals(computed, acc.recoveryCodeHashHex)) {
            RecordFailedAttemptLocked(outError, skipSleepForTest);
            return false;
        }
        acc.recoveryCodeSaltHex.clear();
        acc.recoveryCodeHashHex.clear();
        failedAttempts_ = 0;
        lockoutUntilTickMs_ = 0;
        PersistPendingChallenges();
        return true;
    }

    int GetFailedAttempts() {
        std::lock_guard lk(mu_);
        return failedAttempts_;
    }

    bool IsLockedOut() {
        std::lock_guard lk(mu_);
        return lockoutUntilTickMs_ > NowTickMs();
    }

private:
    std::mutex mu_;
    std::unordered_map<std::string, PendingChallenge> challenges_;
    std::unordered_map<std::string, ActiveUnlockSession> sessions_;
    int failedAttempts_ = 0;
    uint64_t lockoutUntilTickMs_ = 0;
    BruteForceCallback onBruteForce_;

    std::mutex eventsMu_;
    std::vector<DecisionEvent> decisionEvents_;
};

} // namespace qayd::accountability
