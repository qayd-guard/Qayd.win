#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <tlhelp32.h>
#include <winhttp.h>

#include "../common/acl_guard.hpp"
#include "../common/config_model.hpp"
#include "../common/json_lite.hpp"
#include "../common/update_pubkey.hpp"
#include "../common/version.hpp"
#include "../common/win_crypto.hpp"

#include <atomic>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace qayd::updater {

namespace fs = std::filesystem;

struct UpdateStatus {
    bool checked = false;
    bool updateAvailable = false;
    bool verified = false;
    bool installing = false;
    std::string stage;       // "", "checking", "downloading", "verifying", "extracting", "swapping", "restarting", "error"
    int progressPct = 0;
    std::string currentVersion = version::kQaydVersion;
    std::string latestVersion;
    std::string notes;
    std::string error;
    uint64_t zipSize = 0;
    std::string zipSha256;
    std::string zipUrl;
};

class UpdateManager {
public:
    static constexpr wchar_t kInstallDir[] = L"C:\\Program Files\\Qayd";
    static constexpr wchar_t kStageDir[] = L"C:\\ProgramData\\Qayd\\update_stage";
    static constexpr uint64_t kMaxZipBytes = 260ULL * 1024ULL * 1024ULL;
    static constexpr uint64_t kMaxManifestBytes = 1024ULL * 1024ULL;
    static constexpr uint64_t kMaxSigBytes = 16ULL * 1024ULL;

    static void CleanupOldFiles() {
        try {
            if (fs::exists(kInstallDir)) {
                for (const auto& entry : fs::recursive_directory_iterator(
                         kInstallDir, fs::directory_options::skip_permission_denied)) {
                    if (entry.is_regular_file() && entry.path().extension() == L".old") {
                        std::error_code ec;
                        fs::remove(entry.path(), ec);
                    }
                }
            }
            if (fs::exists(kStageDir)) {
                std::error_code ec;
                fs::remove_all(kStageDir, ec);
            }
        } catch (...) {}
    }

    UpdateStatus GetStatus() {
        std::lock_guard lk(mu_);
        return status_;
    }

    json::Object GetStatusJson() {
        auto st = GetStatus();
        json::Object o;
        o["checked"] = st.checked;
        o["updateAvailable"] = st.updateAvailable;
        o["verified"] = st.verified;
        o["installing"] = st.installing;
        o["stage"] = st.stage;
        o["progressPct"] = st.progressPct;
        o["currentVersion"] = st.currentVersion;
        o["latestVersion"] = st.latestVersion;
        o["notes"] = st.notes;
        o["error"] = st.error;
        o["zipSize"] = static_cast<int64_t>(st.zipSize);
        return o;
    }

    UpdateStatus CheckForUpdate() {
        {
            std::lock_guard lk(mu_);
            if (status_.installing) return status_;
            status_.stage = "checking";
            status_.error.clear();
        }

        UpdateStatus next;
        next.checked = true;
        next.currentVersion = version::kQaydVersion;

        // 1. Fetch latest release metadata from hardcoded official GitHub Releases API
        std::string apiJson;
        std::string err;
        if (!HttpsGetMemory(std::wstring(L"https://api.github.com") + version::kGitHubLatestApiPath,
                            kMaxManifestBytes, apiJson, err, true)) {
            next.stage = "error";
            next.error = "تعذّر الاتصال بخادم التحديثات على GitHub: " + err;
            SetStatus(next);
            return next;
        }

        json::Value release;
        if (!json::Parse(apiJson, release) || !release.IsObject()) {
            next.stage = "error";
            next.error = "استجابة غير صالحة من GitHub Releases.";
            SetStatus(next);
            return next;
        }

        std::string tag = release.Get("tag_name").AsString();
        std::string ghBody = release.Get("body").AsString();
        if (tag.empty()) {
            next.stage = "";
            next.updateAvailable = false;
            SetStatus(next);
            return next;
        }

        // Fast check: if tag <= current version, already up-to-date
        if (version::CompareVersions(tag, version::kQaydVersion) <= 0) {
            next.latestVersion = tag;
            next.updateAvailable = false;
            next.stage = "";
            SetStatus(next);
            return next;
        }

        // Locate required signed release assets
        std::string manifestUrl, sigUrl, zipUrl;
        for (const auto& asset : release.Get("assets").AsArray()) {
            if (!asset.IsObject()) continue;
            std::string name = asset.Get("name").AsString();
            std::string url = asset.Get("browser_download_url").AsString();
            if (!StartsWithAllowedDownloadPrefix(url)) continue;
            if (name == "qayd-manifest.json") manifestUrl = url;
            else if (name == "qayd-manifest.sig") sigUrl = url;
            else if (name == "Qayd-Update.zip") zipUrl = url;
        }

        if (manifestUrl.empty() || sigUrl.empty() || zipUrl.empty()) {
            next.latestVersion = tag;
            next.updateAvailable = false;
            next.stage = "error";
            next.error = "الإصدار الجديد (" + tag + ") لا يحتوي على ملفات التحديث الموقّعة رقمياً بعد.";
            SetStatus(next);
            return next;
        }

        // 2. Download signed manifest & raw ECDSA signature
        std::string manifestRaw, sigB64;
        if (!HttpsGetMemory(Utf8ToWide(manifestUrl), kMaxManifestBytes, manifestRaw, err, false) ||
            !HttpsGetMemory(Utf8ToWide(sigUrl), kMaxSigBytes, sigB64, err, false)) {
            next.stage = "error";
            next.error = "تعذّر تنزيل بيان التحديث أو توقيعه الرقمي.";
            SetStatus(next);
            return next;
        }

        // 3. Cryptographically verify ECDSA P-256 signature BEFORE parsing/trusting manifest!
        if (!crypto::VerifyEcdsaP256Signature(manifestRaw.data(), manifestRaw.size(), sigB64, kUpdatePublicKeyXY)) {
            next.stage = "error";
            next.error = "فشل التحقق من التوقيع الرقمي للتحديث — تم رفضه لحماية الجهاز!";
            SetStatus(next);
            return next;
        }

        json::Value manifest;
        if (!json::Parse(manifestRaw, manifest) || !manifest.IsObject()) {
            next.stage = "error";
            next.error = "ملف بيان التحديث غير صالح.";
            SetStatus(next);
            return next;
        }

        std::string mVer = manifest.Get("version").AsString();
        std::string mZipName = manifest.Get("zipName").AsString();
        int64_t mZipSize = manifest.Get("zipSize").AsInt(0);
        std::string mSha = model::ToLowerAscii(manifest.Get("zipSha256").AsString());
        std::string mNotes = manifest.Get("notes").AsString();

        // 4. Enforce strict anti-downgrade & exact metadata checks
        if (mZipName != "Qayd-Update.zip" || mZipSize <= 0 ||
            static_cast<uint64_t>(mZipSize) > kMaxZipBytes || mSha.size() != 64 ||
            version::CompareVersions(mVer, version::kQaydVersion) <= 0) {
            next.stage = "error";
            next.error = "بيانات التحديث غير مطابقة أو تشير إلى إصدار أقدم — تم الرفض.";
            SetStatus(next);
            return next;
        }

        next.latestVersion = mVer;
        next.updateAvailable = true;
        next.verified = true;
        next.zipSize = static_cast<uint64_t>(mZipSize);
        next.zipSha256 = mSha;
        next.zipUrl = zipUrl;
        next.notes = !mNotes.empty() ? mNotes : ghBody;
        next.stage = "";
        SetStatus(next);
        return next;
    }

    // Runs in a detached background thread so UI can poll progress smoothly.
    bool StartInstallAsync(std::string& outErr) {
        if (installingFlag_.exchange(true)) {
            outErr = "عملية تحديث قيد التنفيذ بالفعل.";
            return false;
        }
        UpdateProgress("verifying", 5, "التحقق من الإصدار والتوقيع الرقمي...");

        std::thread([this]() {
            DoInstallWorker();
        }).detach();
        return true;
    }

private:
    std::mutex mu_;
    UpdateStatus status_;
    std::atomic<bool> installingFlag_{ false };

    void SetStatus(const UpdateStatus& st) {
        std::lock_guard lk(mu_);
        status_ = st;
    }

    void UpdateProgress(const std::string& stage, int pct, const std::string& err = "") {
        std::lock_guard lk(mu_);
        status_.installing = (stage != "error" && stage != "");
        status_.stage = stage;
        status_.progressPct = pct;
        if (!err.empty() && stage == "error") status_.error = err;
    }

    static bool StartsWithAllowedDownloadPrefix(const std::string& url) {
        std::string prefix(version::kAllowedDownloadPrefix);
        return url.size() > prefix.size() && url.compare(0, prefix.size(), prefix) == 0;
    }

    static std::wstring Utf8ToWide(const std::string& s) {
        if (s.empty()) return L"";
        int len = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
        if (len <= 0) return L"";
        std::wstring w(len, L'\0');
        MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), len);
        return w;
    }

    static bool CrackHttpsUrl(const std::wstring& url, std::wstring& outHost, INTERNET_PORT& outPort, std::wstring& outPath) {
        URL_COMPONENTS uc{};
        uc.dwStructSize = sizeof(uc);
        wchar_t hostBuf[512]{};
        wchar_t pathBuf[2048]{};
        uc.lpszHostName = hostBuf; uc.dwHostNameLength = 512;
        uc.lpszUrlPath = pathBuf; uc.dwUrlPathLength = 2048;
        if (!WinHttpCrackUrl(url.c_str(), static_cast<DWORD>(url.size()), 0, &uc)) return false;
        if (uc.nScheme != INTERNET_SCHEME_HTTPS) return false;
        outHost = hostBuf;
        outPort = uc.nPort ? uc.nPort : INTERNET_DEFAULT_HTTPS_PORT;
        outPath = pathBuf;
        return !outHost.empty();
    }

    static bool HttpsGetMemory(const std::wstring& url, uint64_t maxBytes, std::string& outData, std::string& outErr, bool isGithubApi) {
        std::wstring host, path;
        INTERNET_PORT port = INTERNET_DEFAULT_HTTPS_PORT;
        if (!CrackHttpsUrl(url, host, port, path)) {
            outErr = "Invalid HTTPS URL";
            return false;
        }

        HINTERNET hSession = WinHttpOpen(L"Qayd-Updater/2.1.0",
                                         WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                         WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        if (!hSession) { outErr = "WinHttpOpen failed"; return false; }
        WinHttpSetTimeouts(hSession, 10000, 10000, 15000, 30000);

        HINTERNET hConn = WinHttpConnect(hSession, host.c_str(), port, 0);
        if (!hConn) { WinHttpCloseHandle(hSession); outErr = "Connect failed"; return false; }

        HINTERNET hReq = WinHttpOpenRequest(hConn, L"GET", path.c_str(), nullptr,
                                            WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
        if (!hReq) { WinHttpCloseHandle(hConn); WinHttpCloseHandle(hSession); outErr = "OpenRequest failed"; return false; }

        LPCWSTR headers = isGithubApi ? L"Accept: application/vnd.github+json\r\n" : WINHTTP_NO_ADDITIONAL_HEADERS;
        bool ok = WinHttpSendRequest(hReq, headers, isGithubApi ? static_cast<DWORD>(-1) : 0,
                                     WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
                  WinHttpReceiveResponse(hReq, nullptr);
        if (ok) {
            DWORD statusCode = 0, sz = sizeof(statusCode);
            WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                WINHTTP_HEADER_NAME_BY_INDEX, &statusCode, &sz, WINHTTP_NO_HEADER_INDEX);
            if (statusCode != 200) {
                ok = false;
                outErr = "HTTP " + std::to_string(statusCode);
            }
        } else {
            outErr = "HTTPS request failed";
        }

        outData.clear();
        if (ok) {
            DWORD avail = 0;
            while (WinHttpQueryDataAvailable(hReq, &avail) && avail > 0) {
                std::string chunk(avail, '\0');
                DWORD read = 0;
                if (!WinHttpReadData(hReq, chunk.data(), avail, &read) || read == 0) break;
                chunk.resize(read);
                outData += chunk;
                if (outData.size() > maxBytes) {
                    ok = false;
                    outErr = "Response exceeded limit";
                    break;
                }
            }
        }
        WinHttpCloseHandle(hReq);
        WinHttpCloseHandle(hConn);
        WinHttpCloseHandle(hSession);
        return ok;
    }

    bool HttpsDownloadFile(const std::wstring& url, const std::wstring& destPath, uint64_t expectedBytes, std::string& outErr) {
        std::wstring host, path;
        INTERNET_PORT port = INTERNET_DEFAULT_HTTPS_PORT;
        if (!CrackHttpsUrl(url, host, port, path)) { outErr = "Invalid HTTPS URL"; return false; }

        HINTERNET hSession = WinHttpOpen(L"Qayd-Updater/2.1.0",
                                         WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                         WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        if (!hSession) { outErr = "WinHttpOpen failed"; return false; }
        WinHttpSetTimeouts(hSession, 15000, 15000, 30000, 60000);

        HINTERNET hConn = WinHttpConnect(hSession, host.c_str(), port, 0);
        if (!hConn) { WinHttpCloseHandle(hSession); outErr = "Connect failed"; return false; }

        HINTERNET hReq = WinHttpOpenRequest(hConn, L"GET", path.c_str(), nullptr,
                                            WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
        if (!hReq) { WinHttpCloseHandle(hConn); WinHttpCloseHandle(hSession); outErr = "OpenRequest failed"; return false; }

        bool ok = WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                     WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
                  WinHttpReceiveResponse(hReq, nullptr);
        if (ok) {
            DWORD statusCode = 0, sz = sizeof(statusCode);
            WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                WINHTTP_HEADER_NAME_BY_INDEX, &statusCode, &sz, WINHTTP_NO_HEADER_INDEX);
            if (statusCode != 200) {
                ok = false;
                outErr = "HTTP " + std::to_string(statusCode);
            }
        } else {
            outErr = "Download request failed";
        }

        uint64_t total = 0;
        if (ok) {
            std::ofstream ofs(destPath.c_str(), std::ios::binary | std::ios::trunc);
            if (!ofs.is_open()) {
                ok = false;
                outErr = "Cannot write update file";
            } else {
                std::vector<char> buf(65536);
                DWORD read = 0;
                while (WinHttpReadData(hReq, buf.data(), static_cast<DWORD>(buf.size()), &read) && read > 0) {
                    total += read;
                    if (total > kMaxZipBytes || (expectedBytes > 0 && total > expectedBytes)) {
                        ok = false;
                        outErr = "Downloaded file exceeded expected size";
                        break;
                    }
                    ofs.write(buf.data(), static_cast<std::streamsize>(read));
                    if (expectedBytes > 0) {
                        int pct = 10 + static_cast<int>((total * 60ULL) / expectedBytes);
                        UpdateProgress("downloading", std::min(70, pct));
                    }
                }
                ofs.flush();
                if (ok && expectedBytes > 0 && total != expectedBytes) {
                    ok = false;
                    outErr = "Incomplete download";
                }
            }
        }
        WinHttpCloseHandle(hReq);
        WinHttpCloseHandle(hConn);
        WinHttpCloseHandle(hSession);
        return ok;
    }

    static bool RunExtractViaUi(const std::wstring& zipPath, const std::wstring& outDir) {
        std::wstring uiExe = std::wstring(kInstallDir) + L"\\QaydUI.exe";
        if (!fs::exists(uiExe)) return false;
        std::wstring cmd = L"\"" + uiExe + L"\" --extract-zip \"" + zipPath + L"\" \"" + outDir + L"\"";
        STARTUPINFOW si{};
        PROCESS_INFORMATION pi{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;
        if (!CreateProcessW(uiExe.c_str(), cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
            return false;
        }
        DWORD wait = WaitForSingleObject(pi.hProcess, 90000);
        DWORD exitCode = 1;
        if (wait == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &exitCode);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        return (wait == WAIT_OBJECT_0 && exitCode == 0);
    }

    static void TerminateExeByName(const wchar_t* exeName) {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE) return;
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) {
            do {
                if (_wcsicmp(pe.szExeFile, exeName) == 0) {
                    HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, pe.th32ProcessID);
                    if (h) {
                        TerminateProcess(h, 1);
                        CloseHandle(h);
                    }
                }
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
    }

    static void UpdateArpDisplayVersion(const std::string& ver) {
        HKEY hKey = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                          L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Qayd",
                          0, KEY_SET_VALUE, &hKey) == ERROR_SUCCESS) {
            std::wstring wver = Utf8ToWide(ver);
            RegSetValueExW(hKey, L"DisplayVersion", 0, REG_SZ,
                           reinterpret_cast<const BYTE*>(wver.c_str()),
                           static_cast<DWORD>((wver.size() + 1) * sizeof(wchar_t)));
            RegCloseKey(hKey);
        }
    }

    void DoInstallWorker() {
        // Re-verify fresh signed manifest right before installing
        auto fresh = CheckForUpdate();
        if (!fresh.updateAvailable || !fresh.verified || fresh.zipUrl.empty()) {
            installingFlag_ = false;
            if (fresh.error.empty()) {
                UpdateProgress("error", 0, "لا يوجد تحديث موقّع أحدث حالياً.");
            }
            return;
        }

        {
            std::lock_guard lk(mu_);
            status_ = fresh;
            status_.installing = true;
            status_.stage = "downloading";
            status_.progressPct = 10;
        }

        std::error_code ec;
        fs::remove_all(kStageDir, ec);
        fs::create_directories(kStageDir, ec);
        // Protect staging directory so non-SYSTEM users cannot swap files between verify & extract
        acl::LockNtfsPath(kStageDir, true);

        std::wstring zipPath = std::wstring(kStageDir) + L"\\Qayd-Update.zip";
        std::wstring extDir = std::wstring(kStageDir) + L"\\extracted";

        std::string err;
        if (!HttpsDownloadFile(Utf8ToWide(fresh.zipUrl), zipPath, fresh.zipSize, err)) {
            fs::remove_all(kStageDir, ec);
            installingFlag_ = false;
            UpdateProgress("error", 0, "تعذّر تنزيل حزمة التحديث: " + err);
            return;
        }

        UpdateProgress("verifying", 74);
        std::string actualSha = model::ToLowerAscii(crypto::ComputeFileSha256Hex(zipPath));
        if (!crypto::ConstantTimeEquals(actualSha, fresh.zipSha256)) {
            fs::remove_all(kStageDir, ec);
            installingFlag_ = false;
            UpdateProgress("error", 0, "فشل التحقق من سلامة الملف (SHA-256) — تم حذف الملف فوراً.");
            return;
        }

        UpdateProgress("extracting", 82);
        fs::create_directories(extDir, ec);
        if (!RunExtractViaUi(zipPath, extDir)) {
            fs::remove_all(kStageDir, ec);
            installingFlag_ = false;
            UpdateProgress("error", 0, "تعذّر فك ضغط حزمة التحديث.");
            return;
        }

        // Verify essential binaries exist inside extracted payload
        for (const wchar_t* reqExe : { L"QaydService.exe", L"QaydGuard.exe", L"QaydAgent.exe", L"QaydUI.exe" }) {
            if (!fs::exists(fs::path(extDir) / reqExe)) {
                fs::remove_all(kStageDir, ec);
                installingFlag_ = false;
                UpdateProgress("error", 0, "حزمة التحديث غير مكتملة.");
                return;
            }
        }

        UpdateProgress("swapping", 92);
        // Atomic rename-and-replace inside C:\Program Files\Qayd (never touches C:\ProgramData\Qayd\config.json!)
        try {
            for (const auto& entry : fs::recursive_directory_iterator(extDir)) {
                if (!entry.is_regular_file()) continue;
                fs::path rel = fs::relative(entry.path(), extDir, ec);
                fs::path dest = fs::path(kInstallDir) / rel;
                fs::create_directories(dest.parent_path(), ec);
                if (fs::exists(dest)) {
                    fs::path oldPath = dest;
                    oldPath += L".old";
                    MoveFileExW(dest.c_str(), oldPath.c_str(), MOVEFILE_REPLACE_EXISTING);
                    MoveFileExW(oldPath.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
                }
                if (!CopyFileW(entry.path().c_str(), dest.c_str(), FALSE)) {
                    throw std::runtime_error("CopyFileW failed");
                }
            }
        } catch (...) {
            installingFlag_ = false;
            UpdateProgress("error", 0, "تعذّر استبدال ملفات البرنامج.");
            return;
        }

        UpdateArpDisplayVersion(fresh.latestVersion);
        acl::LockNtfsPath(kInstallDir, true);
        fs::remove_all(kStageDir, ec);

        UpdateProgress("restarting", 100);
        // Wait briefly so UI receives progress="restarting" & restarts itself smoothly
        Sleep(1200);
        TerminateExeByName(L"QaydAgent.exe");
        TerminateExeByName(L"QaydGuard.exe");
        // Exit with code 1 so Windows SCM failure recovery instantly launches the NEW QaydService.exe!
        ExitProcess(1);
    }
};

} // namespace qayd::updater
