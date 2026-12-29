using System.Text.Json.Serialization;

namespace QaydUI.Models;

public sealed class DomainKeywordExceptionDto
{
    [JsonPropertyName("domain")] public string Domain { get; set; } = "";
    [JsonPropertyName("mode")] public string Mode { get; set; } = "exempt_keywords";
    [JsonPropertyName("keywords")] public List<string> Keywords { get; set; } = [];
}

public sealed class AppKeywordExceptionDto
{
    [JsonPropertyName("processName")] public string ProcessName { get; set; } = "";
    [JsonPropertyName("mode")] public string Mode { get; set; } = "exempt_keywords";
    [JsonPropertyName("keywords")] public List<string> Keywords { get; set; } = [];
}

public sealed class FocusScheduleDto
{
    [JsonPropertyName("name")] public string Name { get; set; } = "Focus";
    [JsonPropertyName("enabled")] public bool Enabled { get; set; } = true;
    [JsonPropertyName("daysMask")] public int DaysMask { get; set; } = 0x7F;
    [JsonPropertyName("startMinutes")] public int StartMinutes { get; set; } = 22 * 60 + 30;
    [JsonPropertyName("endMinutes")] public int EndMinutes { get; set; } = 6 * 60;
    [JsonPropertyName("whitelistedApps")] public List<string> WhitelistedApps { get; set; } = [];
}

public sealed class AccountabilityConfigDto
{
    [JsonPropertyName("mode")] public string Mode { get; set; } = "mobile_app";
    [JsonPropertyName("partnerName")] public string PartnerName { get; set; } = "";
    [JsonPropertyName("ownerAccountEmail")] public string OwnerAccountEmail { get; set; } = "";
    [JsonPropertyName("partnerAccountEmail")] public string PartnerAccountEmail { get; set; } = "";
    [JsonPropertyName("partnerLinkId")] public string PartnerLinkId { get; set; } = "";
    [JsonPropertyName("partnerLinkStatus")] public string PartnerLinkStatus { get; set; } = "none";
    [JsonPropertyName("partnerKeyId")] public string PartnerKeyId { get; set; } = "";
    [JsonPropertyName("timeDelayMinutes")] public int TimeDelayMinutes { get; set; } = 1440;
    [JsonPropertyName("deviceId")] public string DeviceId { get; set; } = "";
    [JsonPropertyName("partnerSecretEncB64")] public string PartnerSecretEncB64 { get; set; } = "";
}

public sealed class ShieldConfigDto
{
    [JsonPropertyName("protectionEnabled")] public bool ProtectionEnabled { get; set; } = true;
    [JsonPropertyName("strictTamperLock")] public bool StrictTamperLock { get; set; } = true;
    [JsonPropertyName("blockAdultSites")] public bool BlockAdultSites { get; set; } = true;
    [JsonPropertyName("enforceSafeSearch")] public bool EnforceSafeSearch { get; set; } = true;
    [JsonPropertyName("enforceYouTubeSafeSearch")] public bool EnforceYouTubeSafeSearch { get; set; } = true;
    [JsonPropertyName("blockDoH")] public bool BlockDoH { get; set; } = true;
    [JsonPropertyName("blockUnsupportedBrowsers")] public bool BlockUnsupportedBrowsers { get; set; } = true;
    [JsonPropertyName("blockNewApps")] public bool BlockNewApps { get; set; } = false;
    [JsonPropertyName("focusModeForceEnabled")] public bool FocusModeForceEnabled { get; set; } = false;
    [JsonPropertyName("enforceExtensionLock")] public bool EnforceExtensionLock { get; set; } = false;
    [JsonPropertyName("disableIncognito")] public bool DisableIncognito { get; set; } = true;
    [JsonPropertyName("upstreamDnsPrimary")] public string UpstreamDnsPrimary { get; set; } = "1.1.1.3";
    [JsonPropertyName("upstreamDnsSecondary")] public string UpstreamDnsSecondary { get; set; } = "94.140.14.15";
    [JsonPropertyName("allowedBrowsers")] public List<string> AllowedBrowsers { get; set; } = ["chrome.exe", "msedge.exe", "firefox.exe"];
    [JsonPropertyName("blockedDomains")] public List<string> BlockedDomains { get; set; } = [];
    [JsonPropertyName("blockedApps")] public List<string> BlockedApps { get; set; } = [];
    [JsonPropertyName("globalKeywords")] public List<string> GlobalKeywords { get; set; } = [];
    [JsonPropertyName("approvedApps")] public List<string> ApprovedApps { get; set; } = [];
    [JsonPropertyName("domainExceptions")] public List<DomainKeywordExceptionDto> DomainExceptions { get; set; } = [];
    [JsonPropertyName("appExceptions")] public List<AppKeywordExceptionDto> AppExceptions { get; set; } = [];
    [JsonPropertyName("focusSchedules")] public List<FocusScheduleDto> FocusSchedules { get; set; } = [];
    [JsonPropertyName("accountability")] public AccountabilityConfigDto Accountability { get; set; } = new();
}

public sealed class ServiceStatusDto
{
    [JsonPropertyName("ok")] public bool Ok { get; set; }
    [JsonPropertyName("serviceRunning")] public bool ServiceRunning { get; set; }
    [JsonPropertyName("dnsProxyRunning")] public bool DnsProxyRunning { get; set; }
    [JsonPropertyName("protectionEnabled")] public bool ProtectionEnabled { get; set; }
    [JsonPropertyName("strictTamperLock")] public bool StrictTamperLock { get; set; }
    [JsonPropertyName("deviceId")] public string DeviceId { get; set; } = "";
    [JsonPropertyName("accountabilityMode")] public string AccountabilityMode { get; set; } = "";
}
