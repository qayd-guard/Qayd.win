#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

namespace qayd::crypto {

inline std::vector<uint8_t> RandomBytes(size_t count) {
    std::vector<uint8_t> out(count, 0);
    if (count == 0) return out;
    BCryptGenRandom(nullptr, out.data(), static_cast<ULONG>(out.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return out;
}

inline std::string ToHex(const std::vector<uint8_t>& bytes) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (uint8_t b : bytes) {
        oss << std::setw(2) << static_cast<unsigned>(b);
    }
    return oss.str();
}

inline std::vector<uint8_t> HexDecode(const std::string& hex) {
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        return -1;
    };
    if (hex.size() % 2 != 0) return {};
    std::vector<uint8_t> out;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        int hi = nibble(hex[i]);
        int lo = nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) return {};
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

inline std::string ToBase32(const std::vector<uint8_t>& data) {
    static constexpr char kAlphabet[] = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // Crockford-like unambiguous
    std::string out;
    uint32_t buffer = 0;
    int bitsLeft = 0;
    for (uint8_t b : data) {
        buffer = (buffer << 8) | b;
        bitsLeft += 8;
        while (bitsLeft >= 5) {
            out.push_back(kAlphabet[(buffer >> (bitsLeft - 5)) & 0x1F]);
            bitsLeft -= 5;
        }
    }
    if (bitsLeft > 0) {
        out.push_back(kAlphabet[(buffer << (5 - bitsLeft)) & 0x1F]);
    }
    return out;
}

inline std::string Base64Encode(const std::vector<uint8_t>& data) {
    if (data.empty()) return "";
    DWORD outLen = 0;
    if (!CryptBinaryToStringA(data.data(), static_cast<DWORD>(data.size()),
                              CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &outLen)) {
        return "";
    }
    std::string out(outLen, '\0');
    if (!CryptBinaryToStringA(data.data(), static_cast<DWORD>(data.size()),
                              CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, out.data(), &outLen)) {
        return "";
    }
    while (!out.empty() && out.back() == '\0') out.pop_back();
    return out;
}

inline std::vector<uint8_t> Base64Decode(const std::string& b64) {
    if (b64.empty()) return {};
    DWORD outLen = 0;
    if (!CryptStringToBinaryA(b64.c_str(), static_cast<DWORD>(b64.size()),
                              CRYPT_STRING_BASE64, nullptr, &outLen, nullptr, nullptr)) {
        return {};
    }
    std::vector<uint8_t> out(outLen, 0);
    if (!CryptStringToBinaryA(b64.c_str(), static_cast<DWORD>(b64.size()),
                              CRYPT_STRING_BASE64, out.data(), &outLen, nullptr, nullptr)) {
        return {};
    }
    out.resize(outLen);
    return out;
}

inline std::vector<uint8_t> Sha256(const void* data, size_t len) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    std::vector<uint8_t> digest(32, 0);
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0) {
        if (BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0) == 0) {
            if (len > 0) {
                BCryptHashData(hHash, reinterpret_cast<PUCHAR>(const_cast<void*>(data)),
                               static_cast<ULONG>(len), 0);
            }
            BCryptFinishHash(hHash, digest.data(), static_cast<ULONG>(digest.size()), 0);
            BCryptDestroyHash(hHash);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    return digest;
}

inline std::vector<uint8_t> HmacSha256(const std::vector<uint8_t>& key, const std::string& message) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    std::vector<uint8_t> digest(32, 0);
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG) == 0) {
        if (BCryptCreateHash(hAlg, &hHash, nullptr, 0,
                             const_cast<PUCHAR>(key.data()), static_cast<ULONG>(key.size()), 0) == 0) {
            if (!message.empty()) {
                BCryptHashData(hHash, reinterpret_cast<PUCHAR>(const_cast<char*>(message.data())),
                               static_cast<ULONG>(message.size()), 0);
            }
            BCryptFinishHash(hHash, digest.data(), static_cast<ULONG>(digest.size()), 0);
            BCryptDestroyHash(hHash);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    return digest;
}

inline bool ConstantTimeEquals(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    uint8_t diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<uint8_t>(a[i]) ^ static_cast<uint8_t>(b[i]);
    }
    return diff == 0;
}

inline std::string DpapiProtectString(const std::string& plaintext) {
    if (plaintext.empty()) return "";
    DATA_BLOB inBlob{ static_cast<DWORD>(plaintext.size()),
                      reinterpret_cast<BYTE*>(const_cast<char*>(plaintext.data())) };
    DATA_BLOB outBlob{};
    if (!CryptProtectData(&inBlob, L"QaydSecret", nullptr, nullptr, nullptr,
                          CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, &outBlob)) {
        return "";
    }
    std::vector<uint8_t> enc(outBlob.pbData, outBlob.pbData + outBlob.cbData);
    LocalFree(outBlob.pbData);
    return Base64Encode(enc);
}

inline std::string DpapiUnprotectString(const std::string& b64) {
    auto enc = Base64Decode(b64);
    if (enc.empty()) return "";
    DATA_BLOB inBlob{ static_cast<DWORD>(enc.size()), enc.data() };
    DATA_BLOB outBlob{};
    if (!CryptUnprotectData(&inBlob, nullptr, nullptr, nullptr, nullptr,
                            CRYPTPROTECT_UI_FORBIDDEN, &outBlob)) {
        return "";
    }
    std::string plain(reinterpret_cast<char*>(outBlob.pbData), outBlob.cbData);
    SecureZeroMemory(outBlob.pbData, outBlob.cbData);
    LocalFree(outBlob.pbData);
    return plain;
}

// Compute 8-char human-typable one-time unlock code bound to DeviceId, RequestId, Action, and ExpiryEpoch
inline std::string ComputeUnlockCode(const std::vector<uint8_t>& secret,
                                     const std::string& deviceId,
                                     const std::string& requestId,
                                     const std::string& action,
                                     uint64_t expiryEpochSec) {
    std::string payload = deviceId + "|" + requestId + "|" + action + "|" + std::to_string(expiryEpochSec);
    auto mac = HmacSha256(secret, payload);
    std::string b32 = ToBase32(mac);
    if (b32.size() > 8) b32.resize(8);
    return b32;
}

inline std::string ComputeFileSha256Hex(const std::wstring& path) {
    HANDLE hFile = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return "";
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    std::vector<uint8_t> digest(32, 0);
    bool ok = false;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0) {
        if (BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0) == 0) {
            std::vector<uint8_t> buf(65536);
            DWORD read = 0;
            while (ReadFile(hFile, buf.data(), static_cast<DWORD>(buf.size()), &read, nullptr) && read > 0) {
                BCryptHashData(hHash, buf.data(), read, 0);
            }
            if (BCryptFinishHash(hHash, digest.data(), static_cast<ULONG>(digest.size()), 0) == 0) {
                ok = true;
            }
            BCryptDestroyHash(hHash);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    CloseHandle(hFile);
    return ok ? ToHex(digest) : "";
}

// Verifies an ECDSA P-256 signature (raw 64-byte IEEE P1363 r||s, Base64-encoded)
// against SHA-256(data) using a raw 64-byte big-endian public key (X||Y).
inline bool VerifyEcdsaP256Signature(const void* data,
                                     size_t len,
                                     const std::string& sigBase64,
                                     const std::array<uint8_t, 64>& pubXY) {
    // Strip whitespace from Base64 signature string
    std::string cleanSig;
    cleanSig.reserve(sigBase64.size());
    for (char c : sigBase64) {
        if (c != ' ' && c != '\r' && c != '\n' && c != '\t') cleanSig.push_back(c);
    }
    auto sig = Base64Decode(cleanSig);
    if (sig.size() != 64) return false;

    auto digest = Sha256(data, len);
    if (digest.size() != 32) return false;

    std::array<uint8_t, 72> blob{};
    BCRYPT_ECCKEY_BLOB hdr{};
    hdr.dwMagic = BCRYPT_ECDSA_PUBLIC_P256_MAGIC;
    hdr.cbKey = 32;
    std::memcpy(blob.data(), &hdr, sizeof(hdr));
    std::memcpy(blob.data() + sizeof(hdr), pubXY.data(), 64);

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_KEY_HANDLE hKey = nullptr;
    bool valid = false;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0) == 0) {
        if (BCryptImportKeyPair(hAlg, nullptr, BCRYPT_ECCPUBLIC_BLOB, &hKey,
                                blob.data(), static_cast<ULONG>(blob.size()), 0) == 0) {
            NTSTATUS st = BCryptVerifySignature(
                hKey, nullptr,
                digest.data(), static_cast<ULONG>(digest.size()),
                sig.data(), static_cast<ULONG>(sig.size()), 0);
            valid = (st == 0);
            BCryptDestroyKey(hKey);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    return valid;
}

} // namespace qayd::crypto
