#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "../common/config_model.hpp"
#include "../common/supabase_config.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <functional>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace qayd::dns {

class DnsProxy {
public:
    using BlockedCallback = std::function<void(const std::string& domain)>;

    DnsProxy() = default;
    ~DnsProxy() { Stop(); }

    void SetBlockedCallback(BlockedCallback cb) { onBlocked_ = std::move(cb); }

    size_t GetBlockedDomainCount() {
        std::shared_lock lock(mu_);
        return blockedSet_.size();
    }

    void UpdateConfig(const model::ShieldConfig& cfg, const std::wstring& adultDomainsFile) {
        std::unique_lock lock(mu_);
        cfg_ = cfg;

        blockedSet_.clear();
        for (const auto& d : cfg.blockedDomains) {
            std::string n = model::NormalizeHost(d);
            if (!n.empty()) blockedSet_.insert(std::move(n));
        }

        if (cfg.blockAdultSites && !adultDomainsFile.empty()) {
            std::ifstream ifs(adultDomainsFile.c_str());
            std::string line;
            while (std::getline(ifs, line)) {
                while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) {
                    line.pop_back();
                }
                if (line.empty() || line[0] == '#') continue;
                // Handle hosts-format ("0.0.0.0 domain.com") or plain domain
                size_t sp = line.find_last_of(" \t");
                std::string dom = (sp != std::string::npos) ? line.substr(sp + 1) : line;
                dom = model::NormalizeHost(dom);
                if (!dom.empty() && dom != "localhost") {
                    blockedSet_.insert(std::move(dom));
                }
            }
        }

        dohDomains_ = {
            "dns.google", "dns.google.com", "8888.google",
            "cloudflare-dns.com", "1dot1dot1dot1.cloudflare-dns.com", "mozilla.cloudflare-dns.com",
            "dns.quad9.net", "dns9.quad9.net", "dns10.quad9.net",
            "doh.opendns.com", "doh.familyshield.opendns.com",
            "dns.adguard.com", "dns.adguard-dns.com",
            "dns.nextdns.io", "doh.cleanbrowsing.org",
            "dns.switch.ch", "doh.dns.sb", "dns.twnic.tw"
        };
    }

    bool Start() {
        if (running_.exchange(true)) return true;
        WSADATA wsa{};
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
            running_ = false;
            return false;
        }

        udpSock_ = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (udpSock_ == INVALID_SOCKET) {
            running_ = false;
            return false;
        }

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(53);
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

        int reuse = 1;
        setsockopt(udpSock_, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));

        if (bind(udpSock_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR) {
            closesocket(udpSock_);
            udpSock_ = INVALID_SOCKET;
            running_ = false;
            return false;
        }

        DWORD timeoutMs = 1000;
        setsockopt(udpSock_, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeoutMs), sizeof(timeoutMs));

        worker_ = std::thread(&DnsProxy::RunUdpLoop, this, udpSock_);

        // Also listen on IPv6 loopback [::1]:53 so IPv6-enabled Wi-Fi adapters are filtered identically!
        udpSock6_ = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
        if (udpSock6_ != INVALID_SOCKET) {
            int reuse6 = 1;
            setsockopt(udpSock6_, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse6), sizeof(reuse6));
            int v6only = 1;
            setsockopt(udpSock6_, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<const char*>(&v6only), sizeof(v6only));
            sockaddr_in6 addr6{};
            addr6.sin6_family = AF_INET6;
            addr6.sin6_port = htons(53);
            addr6.sin6_addr = in6addr_loopback;
            if (bind(udpSock6_, reinterpret_cast<sockaddr*>(&addr6), sizeof(addr6)) == SOCKET_ERROR) {
                closesocket(udpSock6_);
                udpSock6_ = INVALID_SOCKET;
            } else {
                setsockopt(udpSock6_, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeoutMs), sizeof(timeoutMs));
                worker6_ = std::thread(&DnsProxy::RunUdpLoop, this, udpSock6_);
            }
        }
        return true;
    }

    void Stop() {
        if (!running_.exchange(false)) return;
        if (udpSock_ != INVALID_SOCKET) {
            closesocket(udpSock_);
            udpSock_ = INVALID_SOCKET;
        }
        if (udpSock6_ != INVALID_SOCKET) {
            closesocket(udpSock6_);
            udpSock6_ = INVALID_SOCKET;
        }
        if (worker_.joinable()) {
            worker_.join();
        }
        if (worker6_.joinable()) {
            worker6_.join();
        }
        WSACleanup();
    }

    bool IsRunning() const { return running_.load(); }
    uint64_t GetBlockedCount() const { return blockedCount_.load(); }

private:
    std::atomic<bool> running_{ false };
    std::atomic<uint64_t> blockedCount_{ 0 };
    SOCKET udpSock_ = INVALID_SOCKET;
    SOCKET udpSock6_ = INVALID_SOCKET;
    std::thread worker_;
    std::thread worker6_;
    std::shared_mutex mu_;
    model::ShieldConfig cfg_;
    std::unordered_set<std::string> blockedSet_;
    std::unordered_set<std::string> dohDomains_;
    BlockedCallback onBlocked_;
    std::mutex dedupMu_;
    std::unordered_map<std::string, uint64_t> lastLogTick_;

    struct SafeSearchCacheEntry {
        uint32_t ipv4 = 0;
        std::chrono::steady_clock::time_point expires;
    };
    std::mutex cacheMu_;
    std::unordered_map<std::string, SafeSearchCacheEntry> safeSearchVipCache_;

    static bool ParseQName(const uint8_t* pkt, size_t len, size_t offset, std::string& outName, size_t& endOffset) {
        outName.clear();
        size_t pos = offset;
        size_t jumps = 0;
        bool jumped = false;
        endOffset = offset;

        while (pos < len) {
            uint8_t labelLen = pkt[pos];
            if (labelLen == 0) {
                if (!jumped) endOffset = pos + 1;
                return !outName.empty();
            }
            if ((labelLen & 0xC0) == 0xC0) {
                if (pos + 1 >= len) return false;
                if (!jumped) endOffset = pos + 2;
                uint16_t ptr = ((labelLen & 0x3F) << 8) | pkt[pos + 1];
                if (ptr >= len || ++jumps > 16) return false;
                pos = ptr;
                jumped = true;
                continue;
            }
            if (labelLen > 63 || pos + 1 + labelLen > len) return false;
            if (!outName.empty()) outName.push_back('.');
            for (uint8_t i = 0; i < labelLen; ++i) {
                outName.push_back(static_cast<char>(std::tolower(pkt[pos + 1 + i])));
            }
            pos += 1 + labelLen;
        }
        return false;
    }

    bool IsDomainBlocked(const std::string& qname, const model::ShieldConfig& cfg) const {
        if (!cfg.protectionEnabled) return false;
        std::string cur = model::NormalizeHost(qname);
        if (cur.empty()) return false;
        // Never block Qayd's own Supabase approval relay host (prevents self-DoS!)
        if (supabase_cfg::IsProtectedCloudHost(cur)) return false;

        // Check domain + every parent suffix against O(1) hash set
        std::string probe = cur;
        while (!probe.empty()) {
            if (blockedSet_.count(probe) > 0) return true;
            if (cfg.blockDoH && dohDomains_.count(probe) > 0) return true;
            if (cfg.blockTikTok && (probe == "tiktok.com" || probe == "tiktokv.com" || probe == "tiktokcdn.com")) {
                return true;
            }
            size_t dot = probe.find('.');
            if (dot == std::string::npos) break;
            probe = probe.substr(dot + 1);
        }

        // Also check global keywords inside domain name (respecting domainExceptions)
        if (!model::FindKeywordViolation(cur, "", cur, cfg).empty()) {
            return true;
        }
        return false;
    }

    static std::string MapToSafeSearchTarget(const std::string& qname, const model::ShieldConfig& cfg) {
        std::string h = model::NormalizeHost(qname);
        if (cfg.enforceSafeSearch) {
            if (h == "google.com" || (h.rfind("google.", 0) == 0 && h.find('.') != std::string::npos)) {
                return "forcesafesearch.google.com";
            }
            if (h == "bing.com") {
                return "strict.bing.com";
            }
            if (h == "duckduckgo.com") {
                return "safe.duckduckgo.com";
            }
        }
        if (cfg.enforceYouTubeSafeSearch) {
            if (h == "youtube.com" || h == "m.youtube.com" ||
                h == "youtubei.googleapis.com" || h == "youtube.googleapis.com" ||
                h == "youtube-nocookie.com") {
                return "restrict.youtube.com";
            }
        }
        return "";
    }

    static std::vector<uint8_t> BuildBlockedResponse(const uint8_t* req, size_t reqLen, size_t qEnd, uint16_t qtype) {
        std::vector<uint8_t> resp(req, req + std::min(reqLen, qEnd + 4));
        if (resp.size() < 12) return {};
        resp[2] = 0x81; // QR=1, RD=1
        resp[3] = 0x80; // RA=1, RCODE=0 (NOERROR with 0.0.0.0 sinkhole)
        resp[4] = 0; resp[5] = 1; // QDCOUNT = 1
        resp[6] = 0; resp[7] = (qtype == 1) ? 1 : 0; // ANCOUNT = 1 for A record, 0 otherwise (blocks AAAA cleanly)
        resp[8] = 0; resp[9] = 0;
        resp[10] = 0; resp[11] = 0;

        if (qtype == 1) {
            // Answer pointer to offset 12 (0xC00C)
            uint8_t rr[] = {
                0xC0, 0x0C,
                0x00, 0x01, // Type A
                0x00, 0x01, // Class IN
                0x00, 0x00, 0x00, 0x3C, // TTL = 60s
                0x00, 0x04, // RDLENGTH = 4
                0x00, 0x00, 0x00, 0x00 // 0.0.0.0
            };
            resp.insert(resp.end(), std::begin(rr), std::end(rr));
        }
        return resp;
    }

    static std::vector<uint8_t> BuildIpv4AResponse(const uint8_t* req, size_t reqLen, size_t qEnd, uint32_t ipv4NetOrder) {
        std::vector<uint8_t> resp(req, req + std::min(reqLen, qEnd + 4));
        if (resp.size() < 12) return {};
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[4] = 0; resp[5] = 1;
        resp[6] = 0; resp[7] = 1;
        resp[8] = 0; resp[9] = 0;
        resp[10] = 0; resp[11] = 0;

        uint8_t rr[16] = {
            0xC0, 0x0C,
            0x00, 0x01,
            0x00, 0x01,
            0x00, 0x00, 0x01, 0x2C, // TTL 300s
            0x00, 0x04,
            0, 0, 0, 0
        };
        std::memcpy(rr + 12, &ipv4NetOrder, 4);
        resp.insert(resp.end(), std::begin(rr), std::end(rr));
        return resp;
    }

    static bool ForwardDnsUdp(const uint8_t* req, size_t reqLen, const std::string& upstreamIp,
                              std::vector<uint8_t>& outResp) {
        SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (s == INVALID_SOCKET) return false;

        DWORD timeoutMs = 2000;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeoutMs), sizeof(timeoutMs));

        sockaddr_in up{};
        up.sin_family = AF_INET;
        up.sin_port = htons(53);
        if (inet_pton(AF_INET, upstreamIp.c_str(), &up.sin_addr) != 1) {
            closesocket(s);
            return false;
        }

        if (sendto(s, reinterpret_cast<const char*>(req), static_cast<int>(reqLen), 0,
                   reinterpret_cast<sockaddr*>(&up), sizeof(up)) == SOCKET_ERROR) {
            closesocket(s);
            return false;
        }

        uint8_t buf[2048];
        int n = recvfrom(s, reinterpret_cast<char*>(buf), sizeof(buf), 0, nullptr, nullptr);
        closesocket(s);
        if (n <= 0) return false;
        outResp.assign(buf, buf + n);
        return true;
    }

    uint32_t ResolveSafeSearchVip(const std::string& targetHost, const std::string& upstreamIp) {
        auto now = std::chrono::steady_clock::now();
        {
            std::lock_guard lk(cacheMu_);
            auto it = safeSearchVipCache_.find(targetHost);
            if (it != safeSearchVipCache_.end() && it->second.expires > now) {
                return it->second.ipv4;
            }
        }

        // Build minimal A-record query for targetHost
        std::vector<uint8_t> q = { 0x13, 0x37, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
        size_t start = 0;
        while (start < targetHost.size()) {
            size_t dot = targetHost.find('.', start);
            if (dot == std::string::npos) dot = targetHost.size();
            uint8_t len = static_cast<uint8_t>(dot - start);
            q.push_back(len);
            for (size_t i = start; i < dot; ++i) q.push_back(static_cast<uint8_t>(targetHost[i]));
            start = dot + 1;
        }
        q.push_back(0);
        q.push_back(0); q.push_back(1); // QTYPE A
        q.push_back(0); q.push_back(1); // QCLASS IN

        std::vector<uint8_t> resp;
        if (!ForwardDnsUdp(q.data(), q.size(), upstreamIp, resp) || resp.size() < 12) return 0;

        uint16_t ancount = (static_cast<uint16_t>(resp[6]) << 8) | resp[7];
        size_t pos = q.size();
        for (uint16_t i = 0; i < ancount && pos + 12 <= resp.size(); ++i) {
            if ((resp[pos] & 0xC0) == 0xC0) {
                pos += 2;
            } else {
                while (pos < resp.size() && resp[pos] != 0) pos += 1 + resp[pos];
                pos += 1;
            }
            if (pos + 10 > resp.size()) break;
            uint16_t rtype = (static_cast<uint16_t>(resp[pos]) << 8) | resp[pos + 1];
            uint16_t rdlen = (static_cast<uint16_t>(resp[pos + 8]) << 8) | resp[pos + 9];
            pos += 10;
            if (rtype == 1 && rdlen == 4 && pos + 4 <= resp.size()) {
                uint32_t ip = 0;
                std::memcpy(&ip, &resp[pos], 4);
                std::lock_guard lk(cacheMu_);
                safeSearchVipCache_[targetHost] = { ip, now + std::chrono::minutes(5) };
                return ip;
            }
            pos += rdlen;
        }
        return 0;
    }

    void HandlePacket(std::vector<uint8_t> req, SOCKET replySock, sockaddr_storage clientAddr, int clientLen) {
        if (req.size() < 17) return;
        std::string qname;
        size_t qEnd = 0;
        if (!ParseQName(req.data(), req.size(), 12, qname, qEnd)) return;
        if (qEnd + 4 > req.size()) return;
        uint16_t qtype = (static_cast<uint16_t>(req[qEnd]) << 8) | req[qEnd + 1];

        model::ShieldConfig cfgCopy;
        bool blocked = false;
        {
            std::shared_lock lock(mu_);
            cfgCopy = cfg_;
            blocked = IsDomainBlocked(qname, cfg_);
        }

        std::vector<uint8_t> resp;
        if (blocked) {
            blockedCount_.fetch_add(1, std::memory_order_relaxed);
            if (onBlocked_) {
                uint64_t now = GetTickCount64();
                bool shouldLog = false;
                {
                    std::lock_guard dl(dedupMu_);
                    auto& prev = lastLogTick_[qname];
                    if (prev == 0 || (now - prev) > 30000ULL) {
                        prev = now;
                        shouldLog = true;
                    }
                    if (lastLogTick_.size() > 500) lastLogTick_.clear();
                }
                if (shouldLog) onBlocked_(qname);
            }
            resp = BuildBlockedResponse(req.data(), req.size(), qEnd, qtype);
        } else {
            std::string safeTarget = MapToSafeSearchTarget(qname, cfgCopy);
            if (!safeTarget.empty()) {
                if (qtype == 1) {
                    uint32_t vip = ResolveSafeSearchVip(safeTarget, cfgCopy.upstreamDnsPrimary);
                    if (vip != 0) {
                        resp = BuildIpv4AResponse(req.data(), req.size(), qEnd, vip);
                    }
                } else if (qtype == 28 || qtype == 65) {
                    // Suppress AAAA / HTTPS SVBC for SafeSearch-enforced domains so browser uses IPv4 VIP
                    resp = BuildBlockedResponse(req.data(), req.size(), qEnd, qtype);
                }
            }

            if (resp.empty()) {
                if (!ForwardDnsUdp(req.data(), req.size(), cfgCopy.upstreamDnsPrimary, resp)) {
                    ForwardDnsUdp(req.data(), req.size(), cfgCopy.upstreamDnsSecondary, resp);
                }
            }
        }

        if (!resp.empty()) {
            sendto(replySock, reinterpret_cast<const char*>(resp.data()), static_cast<int>(resp.size()), 0,
                   reinterpret_cast<sockaddr*>(&clientAddr), clientLen);
        }
    }

    void RunUdpLoop(SOCKET listenSock) {
        uint8_t buf[2048];
        while (running_) {
            sockaddr_storage clientAddr{};
            int clientLen = sizeof(clientAddr);
            int n = recvfrom(listenSock, reinterpret_cast<char*>(buf), sizeof(buf), 0,
                             reinterpret_cast<sockaddr*>(&clientAddr), &clientLen);
            if (n <= 0) continue;
            std::vector<uint8_t> pkt(buf, buf + n);
            std::thread(&DnsProxy::HandlePacket, this, std::move(pkt), listenSock, clientAddr, clientLen).detach();
        }
    }
};

} // namespace qayd::dns
