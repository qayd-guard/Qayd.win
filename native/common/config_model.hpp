#pragma once

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <set>
#include <string>
#include <vector>

namespace qayd::model {

enum class ExceptionMode {
    ExemptSpecificKeywords = 0,
    ExemptAllKeywords = 1
};

struct DomainKeywordException {
    std::string domain; // e.g. "stackoverflow.com"
    ExceptionMode mode = ExceptionMode::ExemptSpecificKeywords;
    std::vector<std::string> keywords;
};

struct AppKeywordException {
    std::string processName; // e.g. "Code.exe"
    ExceptionMode mode = ExceptionMode::ExemptSpecificKeywords;
    std::vector<std::string> keywords;
};

struct FocusSchedule {
    std::string name;
    bool enabled = true;
    uint8_t daysMask = 0x7F; // Bit 0 = Sun ... Bit 6 = Sat
    int startMinutes = 22 * 60 + 30; // 22:30
    int endMinutes = 6 * 60;         // 06:00
    std::vector<std::string> whitelistedApps; // allowed exe names during focus
};

struct AccountabilityConfig {
    // "mobile_app" (default via Qayd Android), "partner_pin" (offline), "time_delay" (zero setup), "none"
    std::string mode = "mobile_app";
    std::string partnerName;
    std::string ownerAccountEmail;       // Display only (protected user's Supabase account email)
    std::string partnerAccountEmail;     // Display only (partner's Supabase account email)
    std::string partnerLinkId;           // Supabase partner_links UUID
    std::string partnerLinkStatus = "none"; // "none" | "pending" | "active" | "rejected" | "revoked" | "expired"
    std::string partnerSignPubKeyHex;    // 128 hex chars (64 bytes raw X||Y ECDSA P-256)
    std::string partnerKeyId;            // Supabase partner_devices UUID
    std::string supabaseDeviceUuid;      // Supabase devices UUID
    std::string deviceTokenEncB64;       // DPAPI-protected per-device secret token (NEVER exposed to UI!)
    bool pendingRecoveryConsumedAlert = false; // Queued alert after offline recovery code use
    int timeDelayMinutes = 1440;         // 24h fallback/delay
    std::string deviceId;
    std::string partnerSecretEncB64;     // DPAPI-protected master secret
    std::string partnerPinSaltHex;       // Random salt for Partner secret PIN
    std::string partnerPinHashHex;       // SHA-256(salt + ":" + pin)
    std::string recoveryCodeSaltHex;     // Random salt for one-time offline Partner Recovery Code
    std::string recoveryCodeHashHex;     // SHA-256(salt + ":" + UPPER(cleanRecoveryCode))
};

struct ShieldConfig {
    bool protectionEnabled = true;
    bool strictTamperLock = true;
    bool blockAdultSites = true;
    bool enforceSafeSearch = true;
    bool enforceYouTubeSafeSearch = true;
    bool blockDoH = true;
    bool blockUnsupportedBrowsers = true;
    bool blockNewApps = false;
    bool blockVirtualMachines = false;
    bool blockVpnApps = false;
    bool focusModeForceEnabled = false;
    int focusDefaultMinutes = 60;         // Default Deep Focus duration: 1 hour (60 mins)
    uint64_t focusActiveUntilEpoch = 0;   // Epoch seconds when forced Deep Focus ends (0 = indefinite legacy)
    uint64_t focusUndoUntilEpoch = 0;     // 15-second accidental-click undo window after enabling Deep Focus
    bool enforceExtensionLock = false;
    bool disableIncognito = true;
    bool blockYouTubeShorts = false;
    bool blockInstagramReels = false;
    bool blockTikTok = false;
    bool blockImageVideoSearch = false;
    bool blockWhatsAppChannels = false;
    bool blockTelegramSearch = false;
    bool showBlockScreen = true;          // Always freely toggleable WITHOUT partner approval!
    bool notifyPartnerOnTamper = false;   // Optional email alert on tamper/bypass attempts
    std::string motivationalMessage = "غضّ البصر راحة للقلب وصفاء للذهن — أنت أقوى من هذه اللحظة.";

    std::string upstreamDnsPrimary = "1.1.1.3";   // Cloudflare Family
    std::string upstreamDnsSecondary = "94.140.14.15"; // AdGuard Family

    std::vector<std::string> allowedBrowsers = {
        "chrome.exe", "msedge.exe", "firefox.exe"
    };

    std::vector<std::string> blockedDomains;
    std::vector<std::string> blockedApps;
    std::vector<std::string> globalKeywords;
    std::vector<DomainKeywordException> domainExceptions;
    std::vector<AppKeywordException> appExceptions;
    std::vector<FocusSchedule> focusSchedules;
    std::vector<std::string> approvedApps; // Used when blockNewApps == true
    AccountabilityConfig accountability;
};

inline std::string ToLowerAscii(std::string s) {
    for (char& c : s) {
        if (static_cast<unsigned char>(c) < 128) {
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        }
    }
    return s;
}

inline std::string NormalizeHost(std::string host) {
    auto isSpace = [](unsigned char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    while (!host.empty() && isSpace(static_cast<unsigned char>(host.front()))) host.erase(host.begin());
    while (!host.empty() && isSpace(static_cast<unsigned char>(host.back()))) host.pop_back();
    host = ToLowerAscii(std::move(host));
    auto schemePos = host.find("://");
    if (schemePos != std::string::npos) {
        host.erase(0, schemePos + 3);
    }
    auto cutPos = host.find_first_of("/?#: ");
    if (cutPos != std::string::npos) {
        host.resize(cutPos);
    }
    if (host.rfind("www.", 0) == 0) {
        host.erase(0, 4);
    }
    while (!host.empty() && (host.back() == '.' || host.back() == ' ')) {
        host.pop_back();
    }
    return host;
}

inline bool HostMatchesPattern(const std::string& host, const std::string& pattern) {
    std::string h = NormalizeHost(host);
    std::string p = NormalizeHost(pattern);
    if (h.empty() || p.empty()) return false;
    if (h == p) return true;
    if (h.size() > p.size() + 1) {
        size_t pos = h.size() - p.size();
        if (h[pos - 1] == '.' && h.compare(pos, p.size(), p) == 0) {
            return true;
        }
    }
    return false;
}

inline std::string TrimUtf8(std::string s) {
    auto isSpace = [](unsigned char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    while (!s.empty() && isSpace(static_cast<unsigned char>(s.front()))) s.erase(s.begin());
    while (!s.empty() && isSpace(static_cast<unsigned char>(s.back()))) s.pop_back();
    return s;
}

inline void AppendUtf8Codepoint(std::string& out, uint32_t cp) {
    if (cp <= 0x7F) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FF) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0xFFFF) {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0x10FFFF) {
        out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

inline bool IsIgnorableMatchCodepoint(uint32_t cp) {
    // Tatweel (kashida)
    if (cp == 0x0640) return true;
    // Arabic diacritics / tashkeel / Quranic annotation marks
    if ((cp >= 0x0610 && cp <= 0x061A) ||
        (cp >= 0x064B && cp <= 0x065F) ||
        cp == 0x0670 ||
        (cp >= 0x06D6 && cp <= 0x06DC) ||
        (cp >= 0x06DF && cp <= 0x06E4) ||
        cp == 0x06E7 || cp == 0x06E8 ||
        (cp >= 0x06EA && cp <= 0x06ED)) {
        return true;
    }
    // Zero-width, bidi marks, BOM
    if ((cp >= 0x200B && cp <= 0x200F) ||
        (cp >= 0x202A && cp <= 0x202E) ||
        (cp >= 0x2060 && cp <= 0x206F) ||
        cp == 0xFEFF) {
        return true;
    }
    return false;
}

inline std::string NormalizeForMatchUtf8(const std::string& input) {
    std::string out;
    out.reserve(input.size());
    size_t i = 0;
    const size_t n = input.size();
    while (i < n) {
        unsigned char b0 = static_cast<unsigned char>(input[i]);
        if (b0 < 0x80) {
            out.push_back(static_cast<char>(std::tolower(b0)));
            ++i;
            continue;
        }
        uint32_t cp = 0;
        size_t len = 1;
        if ((b0 & 0xE0) == 0xC0 && i + 1 < n) {
            unsigned char b1 = static_cast<unsigned char>(input[i + 1]);
            if ((b1 & 0xC0) == 0x80) {
                cp = ((b0 & 0x1F) << 6) | (b1 & 0x3F);
                len = 2;
            }
        } else if ((b0 & 0xF0) == 0xE0 && i + 2 < n) {
            unsigned char b1 = static_cast<unsigned char>(input[i + 1]);
            unsigned char b2 = static_cast<unsigned char>(input[i + 2]);
            if ((b1 & 0xC0) == 0x80 && (b2 & 0xC0) == 0x80) {
                cp = ((b0 & 0x0F) << 12) | ((b1 & 0x3F) << 6) | (b2 & 0x3F);
                len = 3;
            }
        } else if ((b0 & 0xF8) == 0xF0 && i + 3 < n) {
            unsigned char b1 = static_cast<unsigned char>(input[i + 1]);
            unsigned char b2 = static_cast<unsigned char>(input[i + 2]);
            unsigned char b3 = static_cast<unsigned char>(input[i + 3]);
            if ((b1 & 0xC0) == 0x80 && (b2 & 0xC0) == 0x80 && (b3 & 0xC0) == 0x80) {
                cp = ((b0 & 0x07) << 18) | ((b1 & 0x3F) << 12) | ((b2 & 0x3F) << 6) | (b3 & 0x3F);
                len = 4;
            }
        }
        if (len == 1) {
            // Invalid UTF-8 byte: copy through safely
            out.push_back(input[i]);
            ++i;
            continue;
        }
        i += len;
        if (IsIgnorableMatchCodepoint(cp)) continue;
        // Normalize Arabic letter variants
        if (cp == 0x0622 || cp == 0x0623 || cp == 0x0625 || cp == 0x0671) cp = 0x0627; // آ أ إ ٱ -> ا
        else if (cp == 0x0649) cp = 0x064A; // ى -> ي
        else if (cp == 0x0629) cp = 0x0647; // ة -> ه
        AppendUtf8Codepoint(out, cp);
    }
    return TrimUtf8(std::move(out));
}

inline int HexDigitValue(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

inline std::string PercentDecodeUrl(const std::string& input) {
    std::string out;
    out.reserve(input.size());
    for (size_t i = 0; i < input.size(); ++i) {
        if (input[i] == '%' && i + 2 < input.size()) {
            int hi = HexDigitValue(input[i + 1]);
            int lo = HexDigitValue(input[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
        } else if (input[i] == '+') {
            out.push_back(' ');
            continue;
        }
        out.push_back(input[i]);
    }
    return out;
}

inline bool ContainsWholeWordAsciiOrSubstr(const std::string& haystackLower, const std::string& needleLower) {
    if (needleLower.empty() || haystackLower.empty()) return false;
    bool shortAscii = needleLower.size() <= 4 &&
                      std::all_of(needleLower.begin(), needleLower.end(),
                                  [](unsigned char c) { return std::isalnum(c) != 0; });
    if (!shortAscii) {
        return haystackLower.find(needleLower) != std::string::npos;
    }
    size_t pos = 0;
    while ((pos = haystackLower.find(needleLower, pos)) != std::string::npos) {
        bool leftOk = (pos == 0) || !std::isalnum(static_cast<unsigned char>(haystackLower[pos - 1]));
        size_t endPos = pos + needleLower.size();
        bool rightOk = (endPos == haystackLower.size()) ||
                       !std::isalnum(static_cast<unsigned char>(haystackLower[endPos]));
        if (leftOk && rightOk) return true;
        pos += 1;
    }
    return false;
}

inline bool IsKeywordScanningExempted(const std::string& processName,
                                      const std::string& currentDomain,
                                      const ShieldConfig& cfg) {
    std::string procLower = ToLowerAscii(processName);
    for (const auto& ex : cfg.appExceptions) {
        if (ToLowerAscii(ex.processName) == procLower &&
            ex.mode == ExceptionMode::ExemptAllKeywords) {
            return true;
        }
    }
    if (!currentDomain.empty()) {
        for (const auto& ex : cfg.domainExceptions) {
            if (HostMatchesPattern(currentDomain, ex.domain) &&
                ex.mode == ExceptionMode::ExemptAllKeywords) {
                return true;
            }
        }
    }
    return false;
}

// Evaluates global keywords minus any per-app and per-domain exceptions.
// Returns the first violating keyword, or empty string if allowed.
inline std::string FindKeywordViolation(const std::string& utf8Text,
                                        const std::string& processName,
                                        const std::string& currentDomain,
                                        const ShieldConfig& cfg) {
    if (!cfg.protectionEnabled || cfg.globalKeywords.empty() || utf8Text.empty()) {
        return "";
    }

    std::string procLower = ToLowerAscii(processName);
    std::set<std::string> exempted;

    // 1. Check Per-App Exceptions
    for (const auto& ex : cfg.appExceptions) {
        if (ToLowerAscii(ex.processName) == procLower) {
            if (ex.mode == ExceptionMode::ExemptAllKeywords) {
                return "";
            }
            for (const auto& kw : ex.keywords) {
                std::string nk = NormalizeForMatchUtf8(kw);
                if (!nk.empty()) exempted.insert(std::move(nk));
            }
        }
    }

    // 2. Check Per-Domain Exceptions
    if (!currentDomain.empty()) {
        for (const auto& ex : cfg.domainExceptions) {
            if (HostMatchesPattern(currentDomain, ex.domain)) {
                if (ex.mode == ExceptionMode::ExemptAllKeywords) {
                    return "";
                }
                for (const auto& kw : ex.keywords) {
                    std::string nk = NormalizeForMatchUtf8(kw);
                    if (!nk.empty()) exempted.insert(std::move(nk));
                }
            }
        }
    }

    // 3. Scan normalized text against remaining effective global keywords
    std::string textNorm = NormalizeForMatchUtf8(utf8Text);
    if (textNorm.empty()) return "";
    for (const auto& kw : cfg.globalKeywords) {
        std::string kwNorm = NormalizeForMatchUtf8(kw);
        if (kwNorm.empty() || exempted.count(kwNorm) > 0) continue;
        if (ContainsWholeWordAsciiOrSubstr(textNorm, kwNorm)) {
            return kw;
        }
    }
    return "";
}

inline bool IsActiveMobilePartnerLink(const ShieldConfig& curCfg) {
    return curCfg.accountability.partnerLinkStatus == "active" &&
           !curCfg.accountability.partnerLinkId.empty();
}

inline bool IsStrictAccountabilityConfigured(const ShieldConfig& curCfg) {
    if (curCfg.accountability.mode == "mobile_app" &&
        IsActiveMobilePartnerLink(curCfg) &&
        curCfg.accountability.partnerSignPubKeyHex.size() == 128) {
        return true;
    }
    if (!curCfg.strictTamperLock || curCfg.accountability.mode == "none") return false;
    if (curCfg.accountability.mode == "time_delay") return true;
    if (curCfg.accountability.mode == "partner_pin") {
        return !curCfg.accountability.partnerPinHashHex.empty();
    }
    return false;
}

inline bool IsAccountLockedByPartner(const ShieldConfig& curCfg) {
    return curCfg.accountability.partnerLinkStatus == "active" ||
           (IsStrictAccountabilityConfigured(curCfg) && curCfg.accountability.mode == "mobile_app");
}

} // namespace qayd::model
