#include "../native/common/config_model.hpp"
#include "../native/common/config_serializer.hpp"
#include "../native/common/supabase_config.hpp"
#include "../native/common/win_crypto.hpp"
#include "../native/service/accountability.hpp"

#include <cassert>
#include <iostream>
#include <string>

static bool GenerateEcdsaP256KeypairAndSign(const std::string& message,
                                            std::string& outPubXYHex,
                                            std::string& outSigP1363B64) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_KEY_HANDLE hKey = nullptr;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0) != 0) return false;
    if (BCryptGenerateKeyPair(hAlg, &hKey, 256, 0) != 0) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return false;
    }
    if (BCryptFinalizeKeyPair(hKey, 0) != 0) {
        BCryptDestroyKey(hKey);
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return false;
    }

    ULONG pubSize = 0;
    BCryptExportKey(hKey, nullptr, BCRYPT_ECCPUBLIC_BLOB, nullptr, 0, &pubSize, 0);
    std::vector<uint8_t> pubBlob(pubSize);
    if (BCryptExportKey(hKey, nullptr, BCRYPT_ECCPUBLIC_BLOB, pubBlob.data(), pubSize, &pubSize, 0) != 0 ||
        pubBlob.size() != 72) {
        BCryptDestroyKey(hKey);
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return false;
    }
    std::vector<uint8_t> xy(pubBlob.begin() + 8, pubBlob.end());
    outPubXYHex = qayd::crypto::ToHex(xy);

    auto digest = qayd::crypto::Sha256(message.data(), message.size());
    ULONG sigSize = 0;
    BCryptSignHash(hKey, nullptr, digest.data(), static_cast<ULONG>(digest.size()), nullptr, 0, &sigSize, 0);
    std::vector<uint8_t> sig(sigSize);
    bool ok = (BCryptSignHash(hKey, nullptr, digest.data(), static_cast<ULONG>(digest.size()),
                              sig.data(), sigSize, &sigSize, 0) == 0 && sigSize == 64);
    sig.resize(sigSize);
    outSigP1363B64 = qayd::crypto::Base64Encode(sig);

    BCryptDestroyKey(hKey);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return ok;
}

int main() {
    using namespace qayd::model;
    using namespace qayd::config;
    using namespace qayd::crypto;
    using namespace qayd::accountability;

    // 1. Scoped Keyword Policy Tests
    ShieldConfig cfg;
    cfg.protectionEnabled = true;
    cfg.globalKeywords = { "badword", "كلمة_سيئة", "nsfw" };

    // Default everywhere: triggers in browser and desktop app
    assert(FindKeywordViolation("search badword now", "chrome.exe", "google.com", cfg) == "badword");
    assert(FindKeywordViolation("رسالة تحتوي كلمة_سيئة هنا", "Telegram.exe", "", cfg) == "كلمة_سيئة");

    // Short ASCII word boundary check: "nsfw" should NOT trigger inside "mansfwx"
    assert(FindKeywordViolation("mansfwx", "chrome.exe", "example.com", cfg).empty());
    assert(FindKeywordViolation("this is nsfw content", "chrome.exe", "example.com", cfg) == "nsfw");

    // Arabic substring, diacritics, tatweel, Alef/Ya/Ta-Marbuta normalization & URL percent-decoding
    cfg.globalKeywords.push_back("كوكو");
    assert(FindKeywordViolation("بكوكو", "chrome.exe", "google.com", cfg) == "كوكو");
    assert(FindKeywordViolation("بـكُـوكُـو في الصفحة", "chrome.exe", "example.com", cfg) == "كوكو");
    assert(FindKeywordViolation(PercentDecodeUrl("https://www.google.com/search?q=%D8%A8%D9%83%D9%88%D9%83%D9%88"), "chrome.exe", "google.com", cfg) == "كوكو");
    assert(PercentDecodeUrl("100%+قيد") == "100% قيد");
    cfg.globalKeywords.push_back("مدرسة");
    assert(FindKeywordViolation("بمدرسه", "chrome.exe", "example.com", cfg) == "مدرسة");
    cfg.globalKeywords.pop_back();
    cfg.globalKeywords.pop_back();

    // Per-domain exception (specific keyword)
    cfg.domainExceptions.push_back({ "stackoverflow.com", ExceptionMode::ExemptSpecificKeywords, { "badword" } });
    assert(FindKeywordViolation("how to filter badword in regex", "chrome.exe", "stackoverflow.com", cfg).empty());
    assert(FindKeywordViolation("how to filter badword in regex", "chrome.exe", "sub.stackoverflow.com", cfg).empty());
    // Other keywords still blocked on stackoverflow.com!
    assert(FindKeywordViolation("nsfw link", "chrome.exe", "stackoverflow.com", cfg) == "nsfw");
    // "badword" still blocked on other sites!
    assert(FindKeywordViolation("badword", "chrome.exe", "other-site.com", cfg) == "badword");

    // Per-domain exception (all keywords)
    cfg.domainExceptions.push_back({ "quran.com", ExceptionMode::ExemptAllKeywords, {} });
    assert(FindKeywordViolation("badword nsfw كلمة_سيئة", "msedge.exe", "quran.com", cfg).empty());

    // Per-app exception (specific keyword)
    cfg.appExceptions.push_back({ "Code.exe", ExceptionMode::ExemptSpecificKeywords, { "badword" } });
    assert(FindKeywordViolation("const char* s = \"badword\";", "Code.exe", "", cfg).empty());
    assert(FindKeywordViolation("nsfw", "Code.exe", "", cfg) == "nsfw");

    // 2. JSON Config Serialization Round-Trip
    cfg.blockedDomains = { "evil.example" };
    cfg.focusSchedules.push_back({ "Night", true, 0x7F, 22 * 60 + 30, 6 * 60, { "WINWORD.EXE" } });
    EnsureAccountabilityIdentity(cfg);
    std::string dumped = qayd::json::Dump(SerializeConfig(cfg), 2);
    ShieldConfig loaded;
    assert(DeserializeConfig(dumped, loaded));
    assert(loaded.globalKeywords.size() == 3);
    assert(loaded.domainExceptions.size() == 2);
    assert(loaded.appExceptions.size() == 1);
    assert(loaded.focusSchedules.size() == 1);
    assert(loaded.accountability.deviceId == cfg.accountability.deviceId);

    // 3. Crypto & Unlock Code Verification
    std::string plain = "partner-secret-token-123";
    std::string enc = DpapiProtectString(plain);
    assert(!enc.empty() && enc != plain);
    assert(DpapiUnprotectString(enc) == plain);

    // 4. Mobile App Accountability Model Round-Trip & Legacy Migration
    cfg.accountability.mode = "mobile_app";
    cfg.accountability.ownerAccountEmail = "user@example.com";
    cfg.accountability.partnerAccountEmail = "partner@example.com";
    cfg.accountability.partnerLinkId = "11111111-2222-3333-4444-555555555555";
    cfg.accountability.partnerLinkStatus = "active";
    cfg.accountability.partnerKeyId = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    std::string dumpedMobile = qayd::json::Dump(SerializeConfig(cfg), 2);
    ShieldConfig loadedMobile;
    assert(DeserializeConfig(dumpedMobile, loadedMobile));
    assert(loadedMobile.accountability.mode == "mobile_app");
    assert(loadedMobile.accountability.partnerLinkStatus == "active");
    assert(loadedMobile.accountability.partnerAccountEmail == "partner@example.com");

    // 5. Supabase host protection against self-DoS DNS blocking
    assert(qayd::supabase_cfg::IsProtectedCloudHost("supabase.co"));
    assert(qayd::supabase_cfg::IsProtectedCloudHost("abcdefg.supabase.co"));
    assert(!qayd::supabase_cfg::IsProtectedCloudHost("example.com"));

    // 6. ECDSA P-256 Decision Verification (valid, tampered sig, mismatched targetHash, replay!)
    AccountabilityManager mgr;
    std::string targetJson = "{\"field\":\"blockTikTok\"}";
    std::string targetHash = AccountabilityManager::Sha256HexLower(targetJson);
    std::string reqCode = "A7F3C219";
    std::string devCode = loadedMobile.accountability.deviceId;
    uint64_t decidedAt = 1798541234ULL;
    std::string canonical = AccountabilityManager::BuildCanonicalDecisionPayload(
        reqCode, devCode, "DISABLE_SETTING", targetHash, "approved", decidedAt);

    std::string pubXYHex, sigB64;
    assert(GenerateEcdsaP256KeypairAndSign(canonical, pubXYHex, sigB64));
    assert(pubXYHex.size() == 128);
    loadedMobile.accountability.partnerSignPubKeyHex = pubXYHex;

    PendingChallenge ch;
    ch.requestId = reqCode;
    ch.action = "DISABLE_SETTING";
    ch.detail = "تعطيل TikTok";
    ch.targetJson = targetJson;
    ch.targetSha256 = targetHash;
    ch.mode = "mobile_app";
    mgr.RegisterMobileChallenge(ch, true);

    // Tampered target hash must be REJECTED
    RemoteDecision badHashDec{ "uuid1", reqCode, "DISABLE_SETTING", std::string(64, '0'), "approved", sigB64, "k1", decidedAt };
    PendingChallenge outCh;
    std::string err;
    assert(!mgr.ConsumeRemoteDecision(loadedMobile.accountability, badHashDec, outCh, err, true));

    // Tampered signature must be REJECTED
    std::string badSig = sigB64;
    badSig[0] = (badSig[0] == 'A') ? 'B' : 'A';
    RemoteDecision badSigDec{ "uuid1", reqCode, "DISABLE_SETTING", targetHash, "approved", badSig, "k1", decidedAt };
    assert(!mgr.ConsumeRemoteDecision(loadedMobile.accountability, badSigDec, outCh, err, true));

    // Valid decision succeeds ONCE (even if decided long ago — permanent approval until consumed!)
    RemoteDecision okDec{ "uuid1", reqCode, "DISABLE_SETTING", targetHash, "approved", sigB64, "k1", 1000ULL };
    std::string oldCanonical = AccountabilityManager::BuildCanonicalDecisionPayload(
        reqCode, devCode, "DISABLE_SETTING", targetHash, "approved", 1000ULL);
    std::string oldPub, oldSig;
    assert(GenerateEcdsaP256KeypairAndSign(oldCanonical, oldPub, oldSig));
    loadedMobile.accountability.partnerSignPubKeyHex = oldPub;
    okDec.signatureP1363B64 = oldSig;
    assert(mgr.ConsumeRemoteDecision(loadedMobile.accountability, okDec, outCh, err, true));
    assert(outCh.requestId == reqCode);

    // Replay of the SAME approved decision MUST fail!
    assert(!mgr.ConsumeRemoteDecision(loadedMobile.accountability, okDec, outCh, err, true));

    // 7. Duplicate pending challenge prevention
    PendingChallenge dupCheck;
    assert(!mgr.FindExistingPending("DISABLE_SETTING", targetHash, dupCheck));
    mgr.RegisterMobileChallenge(ch, true);
    assert(mgr.FindExistingPending("DISABLE_SETTING", targetHash, dupCheck));
    assert(dupCheck.requestId == reqCode);

    ShieldConfig pinCfg;
    pinCfg.strictTamperLock = true;
    pinCfg.accountability.mode = "partner_pin";
    pinCfg.accountability.partnerPinSaltHex = "01020304";
    pinCfg.accountability.partnerPinHashHex = AccountabilityManager::HashPartnerPin("01020304", "123456");
    AccountabilityManager pinMgr;
    std::string pinTarget = "{\"field\":\"blockTikTok\"}";
    auto r1 = pinMgr.CreateChallenge(pinCfg, "DISABLE_SETTING", "disable", pinTarget, true);
    auto r2 = pinMgr.CreateChallenge(pinCfg, "DISABLE_SETTING", "disable", pinTarget, true);
    assert(r1.ok && !r1.alreadyPending);
    assert(!r2.ok && r2.alreadyPending && r2.requestId == r1.requestId);
    assert(pinMgr.GetPendingList().size() == 1);
    assert(pinMgr.GetPendingList()[0].Get("targetJson").AsString() == pinTarget);

    // 8. Legacy Yandex purge from allowedBrowsers
    ShieldConfig browserCfg;
    assert(DeserializeConfig("{\"allowedBrowsers\":[\"chrome.exe\",\"yandex.exe\",\"browser.exe\",\"brave.exe\"]}", browserCfg));
    assert(browserCfg.allowedBrowsers.size() == 2);
    assert(browserCfg.allowedBrowsers[0] == "chrome.exe");
    assert(browserCfg.allowedBrowsers[1] == "brave.exe");

    // 9. Empty allowedBrowsers falls back cleanly to Chrome/Edge/Firefox
    ShieldConfig emptyBrCfg;
    assert(DeserializeConfig("{\"allowedBrowsers\":[\"yandex.exe\"]}", emptyBrCfg));
    assert(emptyBrCfg.allowedBrowsers.size() == 3);

    // 10. NormalizeHost strips schemes, www., paths, queries, ports, and whitespace
    assert(NormalizeHost("  https://www.BadSite.ORG:443/path?a=1#top ") == "badsite.org");
    assert(HostMatchesPattern("m.badsite.org", "https://www.badsite.org/foo"));
    assert(!HostMatchesPattern("notbadsite.org", "badsite.org"));

    // 11. Partner account lock blocks logout/switch while linked (even if strictTamperLock is false)
    ShieldConfig acctLockCfg;
    acctLockCfg.strictTamperLock = false;
    acctLockCfg.accountability.mode = "mobile_app";
    acctLockCfg.accountability.partnerLinkStatus = "pending";
    acctLockCfg.accountability.partnerLinkId = "link-pending";
    assert(!IsAccountLockedByPartner(acctLockCfg));
    assert(!IsStrictAccountabilityConfigured(acctLockCfg));

    acctLockCfg.accountability.partnerLinkStatus = "active";
    acctLockCfg.accountability.partnerLinkId = "link-active";
    acctLockCfg.accountability.partnerSignPubKeyHex = std::string(128, 'a');
    assert(IsAccountLockedByPartner(acctLockCfg));
    assert(IsStrictAccountabilityConfigured(acctLockCfg));

    acctLockCfg.accountability.partnerLinkStatus = "active";
    acctLockCfg.accountability.partnerSignPubKeyHex.clear();
    assert(IsAccountLockedByPartner(acctLockCfg));

    acctLockCfg.accountability.partnerLinkStatus = "none";
    acctLockCfg.accountability.partnerLinkId.clear();
    assert(!IsAccountLockedByPartner(acctLockCfg));

    // 12. Canonical decision payload normalizes lowercase Windows deviceId to uppercase Supabase device_code
    std::string lowerDevId = "2944ea2508230003";
    std::string upperDevId = "2944EA2508230003";
    std::string caseTargetHash = AccountabilityManager::Sha256HexLower("{}");
    uint64_t caseDecidedAt = 1798696075ULL;
    std::string signedByPartner = AccountabilityManager::BuildCanonicalDecisionPayload(
        "E3972C05", upperDevId, "UNLINK_PARTNER", caseTargetHash, "approved", caseDecidedAt);
    std::string casePub, caseSig;
    assert(GenerateEcdsaP256KeypairAndSign(signedByPartner, casePub, caseSig));
    AccountabilityConfig lowerDevAcc;
    lowerDevAcc.deviceId = lowerDevId;
    lowerDevAcc.partnerSignPubKeyHex = casePub;
    PendingChallenge caseCh;
    caseCh.requestId = "E3972C05";
    caseCh.action = "UNLINK_PARTNER";
    caseCh.detail = "unlink";
    caseCh.targetJson = "{}";
    caseCh.targetSha256 = caseTargetHash;
    caseCh.mode = "mobile_app";
    AccountabilityManager caseMgr;
    caseMgr.RegisterMobileChallenge(caseCh, true);
    RemoteDecision caseDec{ "uuid-case", "E3972C05", "UNLINK_PARTNER", caseTargetHash, "approved", caseSig, "k-case", caseDecidedAt };
    PendingChallenge caseOut;
    std::string caseErr;
    assert(caseMgr.ConsumeRemoteDecision(lowerDevAcc, caseDec, caseOut, caseErr, true));
    assert(caseOut.requestId == "E3972C05");

    std::cout << "ALL CORE TESTS PASSED!\n";
    return 0;
}
