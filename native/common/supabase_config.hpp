#pragma once

#include <string>

namespace qayd::supabase_cfg {

// Replace these two public values with your Supabase project's Project URL & anon public key.
// NEVER place SUPABASE_SERVICE_ROLE_KEY, RECOVERY_ENC_KEY, or FCM_SERVICE_ACCOUNT_JSON here!
inline constexpr char kSupabaseUrl[] = "https://iudbirarabbqpyrlptbx.supabase.co";
inline constexpr char kSupabaseAnonKey[] = "sb_publishable_gVnYkYrirXbi1eoOJPU_Yw_Cw9hfHov";
inline constexpr char kSupabaseHost[] = "iudbirarabbqpyrlptbx.supabase.co";

inline bool IsSupabaseConfigured() {
    std::string url = kSupabaseUrl;
    std::string key = kSupabaseAnonKey;
    return url.rfind("https://", 0) == 0 &&
           url.find("YOUR_PROJECT_REF") == std::string::npos &&
           !key.empty() &&
           key.find("YOUR_SUPABASE_ANON_KEY") == std::string::npos;
}

inline std::wstring GetSupabaseHostW() {
    std::string h = kSupabaseHost;
    return std::wstring(h.begin(), h.end());
}

inline bool IsProtectedCloudHost(const std::string& normalizedHost) {
    if (normalizedHost.empty()) return false;
    if (normalizedHost == "supabase.co") return true;
    if (normalizedHost.size() > 12 &&
        normalizedHost.compare(normalizedHost.size() - 12, 12, ".supabase.co") == 0) {
        return true;
    }
    std::string h = kSupabaseHost;
    if (h.find("YOUR_PROJECT_REF") == std::string::npos && normalizedHost == h) return true;
    return false;
}

} // namespace qayd::supabase_cfg
