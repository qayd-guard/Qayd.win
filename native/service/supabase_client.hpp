#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <winhttp.h>

#include "../common/json_lite.hpp"
#include "../common/supabase_config.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace qayd::cloud {

struct HttpResponse {
    bool transportOk = false;
    int statusCode = 0;
    std::string body;
    uint64_t serverDateEpochSec = 0;
    std::string error;

    bool IsSuccess() const { return transportOk && statusCode >= 200 && statusCode < 300; }
};

inline std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return L"";
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

inline uint64_t ExtractHttpDateEpochSec(HINTERNET hReq) {
    SYSTEMTIME st{};
    DWORD sz = sizeof(st);
    if (!WinHttpQueryHeaders(hReq, WINHTTP_QUERY_DATE | WINHTTP_QUERY_FLAG_SYSTEMTIME,
                             WINHTTP_HEADER_NAME_BY_INDEX, &st, &sz, WINHTTP_NO_HEADER_INDEX)) {
        return 0;
    }
    FILETIME ft{};
    if (!SystemTimeToFileTime(&st, &ft)) return 0;
    ULARGE_INTEGER uli{};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    if (uli.QuadPart < 116444736000000000ULL) return 0;
    return (uli.QuadPart - 116444736000000000ULL) / 10000000ULL;
}

inline HttpResponse PostJson(const std::string& path,
                             const json::Object& bodyObj,
                             const std::string& bearerJwt = "",
                             const std::string& deviceToken = "",
                             DWORD timeoutMs = 8000) {
    HttpResponse res;
    if (!supabase_cfg::IsSupabaseConfigured()) {
        res.error = "لم يتم ضبط مفاتيح خادم قَيد (Supabase) في هذا الإصدار بعد.";
        return res;
    }

    std::string payload = json::Dump(json::Value(bodyObj), 0);
    std::wstring hostW = supabase_cfg::GetSupabaseHostW();
    std::wstring pathW = Utf8ToWide(path);

    HINTERNET hSession = WinHttpOpen(L"QaydWindows/3.0",
                                     WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                     WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) {
        res.error = "تعذّر تهيئة الاتصال الآمن HTTPS.";
        return res;
    }
    WinHttpSetTimeouts(hSession, 4000, 4000, timeoutMs, timeoutMs);

    HINTERNET hConn = WinHttpConnect(hSession, hostW.c_str(), INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (!hConn) {
        WinHttpCloseHandle(hSession);
        res.error = "تعذّر الاتصال بخادم الموافقات (تحقق من الإنترنت).";
        return res;
    }

    // WINHTTP_FLAG_SECURE strictly verifies the server TLS certificate (never disabled!)
    HINTERNET hReq = WinHttpOpenRequest(hConn, L"POST", pathW.c_str(), nullptr,
                                        WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                        WINHTTP_FLAG_SECURE);
    if (!hReq) {
        WinHttpCloseHandle(hConn);
        WinHttpCloseHandle(hSession);
        res.error = "تعذّر إنشاء طلب HTTPS.";
        return res;
    }

    std::wstring headers = L"Content-Type: application/json; charset=utf-8\r\n";
    headers += L"apikey: " + Utf8ToWide(supabase_cfg::kSupabaseAnonKey) + L"\r\n";
    if (!bearerJwt.empty()) {
        headers += L"Authorization: Bearer " + Utf8ToWide(bearerJwt) + L"\r\n";
    }
    if (!deviceToken.empty()) {
        headers += L"X-Qayd-Device-Token: " + Utf8ToWide(deviceToken) + L"\r\n";
    }

    BOOL ok = WinHttpSendRequest(hReq, headers.c_str(), static_cast<DWORD>(headers.size()),
                                 payload.empty() ? WINHTTP_NO_REQUEST_DATA : const_cast<char*>(payload.data()),
                                 static_cast<DWORD>(payload.size()),
                                 static_cast<DWORD>(payload.size()), 0);
    if (!ok || !WinHttpReceiveResponse(hReq, nullptr)) {
        res.error = "لا يوجد اتصال بخادم قَيد حالياً.";
        WinHttpCloseHandle(hReq);
        WinHttpCloseHandle(hConn);
        WinHttpCloseHandle(hSession);
        return res;
    }

    DWORD status = 0;
    DWORD statusSize = sizeof(status);
    WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusSize, WINHTTP_NO_HEADER_INDEX);
    res.statusCode = static_cast<int>(status);
    res.serverDateEpochSec = ExtractHttpDateEpochSec(hReq);

    std::string bodyOut;
    constexpr size_t kMaxRespBytes = 256 * 1024;
    while (bodyOut.size() < kMaxRespBytes) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(hReq, &avail) || avail == 0) break;
        DWORD toRead = (avail > 8192) ? 8192 : avail;
        std::vector<char> buf(toRead);
        DWORD read = 0;
        if (!WinHttpReadData(hReq, buf.data(), toRead, &read) || read == 0) break;
        bodyOut.append(buf.data(), read);
    }

    WinHttpCloseHandle(hReq);
    WinHttpCloseHandle(hConn);
    WinHttpCloseHandle(hSession);

    res.transportOk = true;
    res.body = std::move(bodyOut);
    if (!res.IsSuccess()) {
        json::Value doc;
        if (json::Parse(res.body, doc) && doc.IsObject()) {
            std::string errMsg = doc.Get("error").AsString();
            if (errMsg.empty()) errMsg = doc.Get("error_description").AsString();
            if (errMsg.empty()) errMsg = doc.Get("msg").AsString();
            if (errMsg.empty()) errMsg = doc.Get("message").AsString();
            if (!errMsg.empty()) res.error = errMsg;
        }
        if (res.error.empty()) {
            res.error = "HTTP " + std::to_string(res.statusCode);
        }
    }
    return res;
}

struct AuthResult {
    bool ok = false;
    std::string accessToken;
    std::string email;
    std::string userId;
    bool emailConfirmationRequired = false;
    std::string error;
};

inline AuthResult AuthSignIn(const std::string& email, const std::string& password) {
    AuthResult out;
    json::Object req;
    req["email"] = email;
    req["password"] = password;
    auto resp = PostJson("/auth/v1/token?grant_type=password", req);
    if (!resp.IsSuccess()) {
        out.error = resp.error.empty() ? "فشل تسجيل الدخول." : resp.error;
        return out;
    }
    json::Value doc;
    if (!json::Parse(resp.body, doc) || !doc.IsObject()) {
        out.error = "استجابة غير صالحة من الخادم.";
        return out;
    }
    out.accessToken = doc.Get("access_token").AsString();
    const auto& u = doc.Get("user");
    if (u.IsObject()) {
        out.email = u.Get("email").AsString(email);
        out.userId = u.Get("id").AsString();
    }
    if (out.accessToken.empty()) {
        out.error = "تعذّر الحصول على جلسة الدخول.";
        return out;
    }
    out.ok = true;
    return out;
}

inline AuthResult AuthSignUp(const std::string& email, const std::string& password, const std::string& displayName = "") {
    AuthResult out;
    json::Object req;
    req["email"] = email;
    req["password"] = password;
    if (!displayName.empty()) {
        json::Object data;
        data["display_name"] = displayName;
        req["data"] = json::Value(std::move(data));
    }
    auto resp = PostJson("/auth/v1/signup", req);
    if (!resp.IsSuccess()) {
        out.error = resp.error.empty() ? "فشل إنشاء الحساب." : resp.error;
        return out;
    }
    json::Value doc;
    if (!json::Parse(resp.body, doc) || !doc.IsObject()) {
        out.error = "استجابة غير صالحة من الخادم.";
        return out;
    }
    out.accessToken = doc.Get("access_token").AsString();
    const auto& u = doc.Get("user");
    if (u.IsObject()) {
        out.email = u.Get("email").AsString(email);
        out.userId = u.Get("id").AsString();
    } else {
        out.email = doc.Get("email").AsString(email);
        out.userId = doc.Get("id").AsString();
    }
    out.emailConfirmationRequired = out.accessToken.empty();
    out.ok = true;
    return out;
}

} // namespace qayd::cloud
