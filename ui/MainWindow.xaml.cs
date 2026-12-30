using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media.Imaging;
using Microsoft.Web.WebView2.Core;
using Microsoft.Win32;
using QaydUI.Services;

namespace QaydUI;

public partial class MainWindow : Window
{
    private readonly PipeClient _pipe = new();
    private bool _webReady;

    [DllImport("dwmapi.dll", PreserveSig = true)]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

    [DllImport("user32.dll")]
    private static extern bool ReleaseCapture();

    [DllImport("user32.dll")]
    private static extern IntPtr SendMessage(IntPtr hWnd, int msg, int wParam, int lParam);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(IntPtr hIcon);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern uint ExtractIconExW(string lpszFile, int nIconIndex, IntPtr[]? phiconLarge, IntPtr[]? phiconSmall, uint nIcons);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct SHFILEINFOW
    {
        public IntPtr hIcon;
        public int iIcon;
        public uint dwAttributes;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szDisplayName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 80)]
        public string szTypeName;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr SHGetFileInfoW(string pszPath, uint dwFileAttributes, ref SHFILEINFOW psfi, uint cbFileInfo, uint uFlags);

    private const uint SHGFI_ICON = 0x100;
    private const uint SHGFI_LARGEICON = 0x0;

    private const int DWMWA_USE_IMMERSIVE_DARK_MODE = 20;
    private const int DWMWA_WINDOW_CORNER_PREFERENCE = 33;
    private const int DWMWA_SYSTEMBACKDROP_TYPE = 38;
    private const int DWMWCP_ROUND = 2;
    private const int DWMSBT_TRANSIENTWINDOW = 3; // Acrylic backdrop (Win11)
    private const int WM_NCLBUTTONDOWN = 0xA1;
    private const int HT_CAPTION = 0x2;

    public MainWindow()
    {
        InitializeComponent();
        SourceInitialized += OnSourceInitialized;
        Loaded += OnLoaded;
    }

    private void OnSourceInitialized(object? sender, EventArgs e)
    {
        var hwnd = new WindowInteropHelper(this).Handle;
        int dark = 1;
        DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, ref dark, sizeof(int));
        int corner = DWMWCP_ROUND;
        DwmSetWindowAttribute(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, ref corner, sizeof(int));
        int backdrop = DWMSBT_TRANSIENTWINDOW;
        DwmSetWindowAttribute(hwnd, DWMWA_SYSTEMBACKDROP_TYPE, ref backdrop, sizeof(int));
    }

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        try
        {
            string userDataDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Qayd", "WebView2Cache");
            Directory.CreateDirectory(userDataDir);

            var env = await CoreWebView2Environment.CreateAsync(null, userDataDir);
            await WebView.EnsureCoreWebView2Async(env);

            var core = WebView.CoreWebView2;
            core.Settings.AreDefaultContextMenusEnabled = false;
            core.Settings.AreDevToolsEnabled = false;
            core.Settings.IsStatusBarEnabled = false;
            core.Settings.IsZoomControlEnabled = false;

            string wwwroot = Path.Combine(AppContext.BaseDirectory, "wwwroot");
            if (!Directory.Exists(wwwroot))
            {
                wwwroot = Path.Combine(Directory.GetCurrentDirectory(), "wwwroot");
            }

            core.SetVirtualHostNameToFolderMapping(
                "qayd.local",
                wwwroot,
                CoreWebView2HostResourceAccessKind.Allow);

            core.WebMessageReceived += OnWebMessageReceived;
            _webReady = true;
            core.Navigate("https://qayd.local/index.html");
        }
        catch (Exception ex)
        {
            MessageBox.Show(
                "تعذر تشغيل واجهة WebView2. تأكد من توفر Microsoft Edge WebView2 Runtime.\n\n" + ex.Message,
                "قَيد",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
        }
    }

    private void PostReply(string? reqId, object payload)
    {
        if (!_webReady || string.IsNullOrEmpty(reqId)) return;
        string json = JsonSerializer.Serialize(new { reqId, payload });
        Dispatcher.Invoke(() => WebView.CoreWebView2.PostWebMessageAsJson(json));
    }

    private async void OnWebMessageReceived(object? sender, CoreWebView2WebMessageReceivedEventArgs e)
    {
        try
        {
            using var doc = JsonDocument.Parse(e.WebMessageAsJson);
            var root = doc.RootElement;
            string action = root.TryGetProperty("action", out var a) ? (a.GetString() ?? "") : "";
            string? reqId = root.TryGetProperty("reqId", out var r) ? r.GetString() : null;

            switch (action)
            {
                case "window_drag":
                    Dispatcher.Invoke(() =>
                    {
                        var hwnd = new WindowInteropHelper(this).Handle;
                        ReleaseCapture();
                        SendMessage(hwnd, WM_NCLBUTTONDOWN, HT_CAPTION, 0);
                    });
                    return;

                case "window_minimize":
                    Dispatcher.Invoke(() => WindowState = WindowState.Minimized);
                    return;

                case "window_maximize":
                    Dispatcher.Invoke(() => WindowState =
                        WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized);
                    return;

                case "window_close":
                    Dispatcher.Invoke(Close);
                    return;

                case "restart_self":
                    Dispatcher.Invoke(() =>
                    {
                        string self = Environment.ProcessPath ?? Path.Combine(@"C:\Program Files\Qayd", "QaydUI.exe");
                        if (File.Exists(self))
                        {
                            Process.Start(new ProcessStartInfo(self)
                            {
                                UseShellExecute = true,
                                WorkingDirectory = Path.GetDirectoryName(self) ?? @"C:\Program Files\Qayd"
                            });
                        }
                        Close();
                    });
                    return;

                case "copy_text":
                {
                    string text = root.TryGetProperty("text", out var t) ? (t.GetString() ?? "") : "";
                    Dispatcher.Invoke(() => Clipboard.SetText(text));
                    PostReply(reqId, new { ok = true });
                    return;
                }

                case "restart_browsers":
                {
                    string browser = root.TryGetProperty("browser", out var br) ? (br.GetString() ?? "all").ToLowerInvariant() : "all";
                    bool openExt = root.TryGetProperty("openExtensions", out var oe) && oe.GetBoolean();
                    string extPath = @"C:\Program Files\Qayd\extension";
                    if (!Directory.Exists(extPath)) extPath = Path.Combine(AppContext.BaseDirectory, "extension");
                    if (openExt) Dispatcher.Invoke(() => Clipboard.SetText(extPath));

                    var restarted = await Task.Run(() =>
                    {
                        string localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                        var defs = new (string key, string procName, string[] paths, string extUrl)[]
                        {
                            ("chrome",  "chrome",  [@"C:\Program Files\Google\Chrome\Application\chrome.exe", @"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"], "chrome://extensions"),
                            ("edge",    "msedge",  [@"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", @"C:\Program Files\Microsoft\Edge\Application\msedge.exe"], "edge://extensions"),
                            ("brave",   "brave",   [@"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe", Path.Combine(localApp, @"BraveSoftware\Brave-Browser\Application\brave.exe")], "brave://extensions"),
                            ("opera",   "opera",   [Path.Combine(localApp, @"Programs\Opera\opera.exe"), Path.Combine(localApp, @"Programs\Opera GX\opera.exe")], "opera://extensions"),
                            ("vivaldi", "vivaldi", [Path.Combine(localApp, @"Vivaldi\Application\vivaldi.exe"), @"C:\Program Files\Vivaldi\Application\vivaldi.exe"], "vivaldi://extensions")
                        };

                        var toReopen = new List<(string exe, string args)>();
                        int closedCount = 0;

                        foreach (var d in defs)
                        {
                            if (browser != "all" && browser != d.key) continue;
                            var procs = Process.GetProcessesByName(d.procName);
                            if (procs.Length == 0)
                            {
                                if (openExt && browser == d.key)
                                {
                                    string? exe = d.paths.FirstOrDefault(File.Exists);
                                    if (exe is not null) toReopen.Add((exe, d.extUrl));
                                }
                                continue;
                            }

                            closedCount += procs.Length;
                            foreach (var p in procs)
                            {
                                try { if (p.MainWindowHandle != IntPtr.Zero) p.CloseMainWindow(); } catch { }
                            }
                            Thread.Sleep(1000);
                            foreach (var p in Process.GetProcessesByName(d.procName))
                            {
                                try { p.Kill(); } catch { }
                            }
                            Thread.Sleep(400);

                            string? launchExe = d.paths.FirstOrDefault(File.Exists);
                            if (launchExe is not null)
                            {
                                toReopen.Add((launchExe, openExt ? d.extUrl : ""));
                            }
                        }

                        foreach (var item in toReopen)
                        {
                            try
                            {
                                var psi = string.IsNullOrEmpty(item.args)
                                    ? new ProcessStartInfo(item.exe) { UseShellExecute = true }
                                    : new ProcessStartInfo(item.exe, item.args) { UseShellExecute = true };
                                Process.Start(psi);
                            }
                            catch { }
                        }

                        return new { closedCount, reopened = toReopen.Count };
                    });

                    PostReply(reqId, new { ok = true, closedCount = restarted.closedCount, reopened = restarted.reopened });
                    return;
                }

                case "open_chrome_extensions":
                {
                    string extPath = @"C:\Program Files\Qayd\extension";
                    if (!Directory.Exists(extPath))
                    {
                        extPath = Path.Combine(AppContext.BaseDirectory, "extension");
                    }
                    Dispatcher.Invoke(() => Clipboard.SetText(extPath));

                    string browser = root.TryGetProperty("browser", out var br) ? (br.GetString() ?? "auto").ToLowerInvariant() : "auto";
                    string localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                    var browsers = new (string key, string[] paths, string url)[]
                    {
                        ("chrome", [@"C:\Program Files\Google\Chrome\Application\chrome.exe", @"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"], "chrome://extensions"),
                        ("edge", [@"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", @"C:\Program Files\Microsoft\Edge\Application\msedge.exe"], "edge://extensions"),
                        ("brave", [@"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe", Path.Combine(localApp, @"BraveSoftware\Brave-Browser\Application\brave.exe")], "brave://extensions"),
                        ("opera", [Path.Combine(localApp, @"Programs\Opera\opera.exe"), Path.Combine(localApp, @"Programs\Opera GX\opera.exe")], "opera://extensions"),
                        ("vivaldi", [Path.Combine(localApp, @"Vivaldi\Application\vivaldi.exe"), @"C:\Program Files\Vivaldi\Application\vivaldi.exe"], "vivaldi://extensions")
                    };

                    bool launched = false;
                    foreach (var b in browsers)
                    {
                        if (browser != "auto" && browser != b.key) continue;
                        string? exe = b.paths.FirstOrDefault(File.Exists);
                        if (exe is not null)
                        {
                            Process.Start(new ProcessStartInfo(exe, b.url) { UseShellExecute = true });
                            launched = true;
                            break;
                        }
                    }
                    if (!launched)
                    {
                        Process.Start(new ProcessStartInfo("msedge.exe", "edge://extensions") { UseShellExecute = true });
                    }
                    PostReply(reqId, new { ok = true, extPath });
                    return;
                }

                case "open_external":
                {
                    string url = root.TryGetProperty("url", out var u) ? (u.GetString() ?? "") : "";
                    if (url.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                    {
                        Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
                    }
                    PostReply(reqId, new { ok = true });
                    return;
                }

                case "save_partner_guide":
                {
                    string content = root.TryGetProperty("content", out var c) ? (c.GetString() ?? "") : "";
                    string fileName = root.TryGetProperty("fileName", out var f) ? (f.GetString() ?? "qayd-partner-card.txt") : "qayd-partner-card.txt";
                    string? savedPath = null;
                    Dispatcher.Invoke(() =>
                    {
                        var dlg = new SaveFileDialog
                        {
                            Title = "حفظ بطاقة شريك الأمان",
                            FileName = fileName,
                            Filter = "Text/HTML Files|*.html;*.txt|All Files|*.*"
                        };
                        if (dlg.ShowDialog(this) == true)
                        {
                            File.WriteAllText(dlg.FileName, content);
                            savedPath = dlg.FileName;
                        }
                    });
                    PostReply(reqId, new { ok = savedPath is not null, path = savedPath });
                    return;
                }

                case "list_installed_apps":
                {
                    var apps = await Task.Run(ScanInstalledApps);
                    PostReply(reqId, new { ok = true, apps });
                    return;
                }

                case "snapshot_baseline_apps":
                {
                    var exes = await Task.Run(ScanBaselineApps);
                    PostReply(reqId, new { ok = true, apps = exes });
                    return;
                }

                case "pipe":
                {
                    if (!root.TryGetProperty("data", out var dataEl))
                    {
                        PostReply(reqId, new { ok = false, error = "Missing data payload" });
                        return;
                    }
                    try
                    {
                        var rawPayload = JsonSerializer.Deserialize<object>(dataEl.GetRawText())!;
                        using var respDoc = await _pipe.SendCommandAsync(rawPayload);
                        var parsed = JsonSerializer.Deserialize<JsonElement>(respDoc.RootElement.GetRawText());
                        PostReply(reqId, parsed);
                    }
                    catch (Exception ex)
                    {
                        PostReply(reqId, new { ok = false, offline = true, error = ex.Message });
                    }
                    return;
                }
            }
        }
        catch (Exception ex)
        {
            Debug.WriteLine(ex.Message);
        }
    }

    private sealed record InstalledAppEntry(string name, string exe, string path, string icon);

    private static readonly Dictionary<string, string> _iconCache = new(StringComparer.OrdinalIgnoreCase);

    private static string ExtractIconDataUri(string? iconHint, string exePath)
    {
        string key = !string.IsNullOrWhiteSpace(iconHint) ? $"{iconHint}|{exePath}" : exePath;
        lock (_iconCache)
        {
            if (_iconCache.TryGetValue(key, out string? cached)) return cached;
        }

        string dataUri = "";
        IntPtr hIcon = IntPtr.Zero;
        try
        {
            // Try iconHint first (e.g. "C:\app\app.ico,0" or "C:\app\app.exe,0"), then exePath
            foreach (string? raw in new[] { iconHint, exePath })
            {
                if (string.IsNullOrWhiteSpace(raw)) continue;
                string candidate = raw.Trim().Trim('"');
                int idx = 0;
                int comma = candidate.LastIndexOf(',');
                if (comma > 0)
                {
                    if (int.TryParse(candidate[(comma + 1)..].Trim(), out int parsed)) idx = parsed;
                    candidate = candidate[..comma].Trim().Trim('"');
                }
                if (!File.Exists(candidate)) continue;

                var large = new IntPtr[1];
                uint extracted = ExtractIconExW(candidate, idx, large, null, 1);
                if (extracted > 0 && large[0] != IntPtr.Zero)
                {
                    hIcon = large[0];
                    break;
                }

                var sfi = new SHFILEINFOW();
                IntPtr res = SHGetFileInfoW(candidate, 0, ref sfi, (uint)Marshal.SizeOf<SHFILEINFOW>(), SHGFI_ICON | SHGFI_LARGEICON);
                if (res != IntPtr.Zero && sfi.hIcon != IntPtr.Zero)
                {
                    hIcon = sfi.hIcon;
                    break;
                }
            }

            if (hIcon != IntPtr.Zero)
            {
                var bmp = Imaging.CreateBitmapSourceFromHIcon(hIcon, Int32Rect.Empty, BitmapSizeOptions.FromWidthAndHeight(32, 32));
                bmp.Freeze();
                var enc = new PngBitmapEncoder();
                enc.Frames.Add(BitmapFrame.Create(bmp));
                using var ms = new MemoryStream();
                enc.Save(ms);
                dataUri = "data:image/png;base64," + Convert.ToBase64String(ms.ToArray());
            }
        }
        catch
        {
            dataUri = "";
        }
        finally
        {
            if (hIcon != IntPtr.Zero) DestroyIcon(hIcon);
        }

        lock (_iconCache)
        {
            _iconCache[key] = dataUri;
        }
        return dataUri;
    }

    private static bool IsIgnoredExe(string exeLower)
    {
        string[] skip = ["unins", "setup", "install", "update", "crash", "helper", "redist", "vc_", "uninstall", "dxweb", "elevate"];
        return skip.Any(s => exeLower.Contains(s, StringComparison.OrdinalIgnoreCase));
    }

    // Excludes ONLY generic installer/updater names so downloaded installers can never piggyback on approvedApps,
    // while KEEPING legitimate app helpers/subprocesses like steamwebhelper.exe, crashpad_handler.exe, etc.
    private static bool IsGenericInstallerExe(string exeLower)
    {
        string[] exact =
        [
            "setup.exe", "install.exe", "installer.exe", "webinstaller.exe",
            "update.exe", "updater.exe", "uninstall.exe", "downloader.exe",
            "bootstrapper.exe", "dxsetup.exe", "dxwebsetup.exe",
            "vc_redist.x64.exe", "vc_redist.x86.exe"
        ];
        if (exact.Contains(exeLower, StringComparer.OrdinalIgnoreCase)) return true;
        if (exeLower.StartsWith("unins", StringComparison.OrdinalIgnoreCase) && exeLower.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            string mid = exeLower[5..^4];
            if (mid.Length == 0 || mid.All(char.IsDigit)) return true;
        }
        if (exeLower.EndsWith("setup.exe", StringComparison.OrdinalIgnoreCase) ||
            exeLower.EndsWith("installer.exe", StringComparison.OrdinalIgnoreCase) ||
            exeLower.EndsWith("uninstall.exe", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }
        return false;
    }

    private static bool IsSafeAppDirectory(string? dirPath)
    {
        if (string.IsNullOrWhiteSpace(dirPath)) return false;
        try
        {
            string norm = Path.GetFullPath(dirPath.Trim().Trim('"')).TrimEnd('\\', '/');
            if (norm.Length <= 3 || !Directory.Exists(norm)) return false;
            string lower = norm.ToLowerInvariant();
            if (lower.StartsWith(@"c:\windows")) return false;

            string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile).TrimEnd('\\', '/').ToLowerInvariant();
            string[] broadRoots =
            [
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles).TrimEnd('\\', '/').ToLowerInvariant(),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86).TrimEnd('\\', '/').ToLowerInvariant(),
                @"c:\program files",
                @"c:\program files (x86)",
                @"c:\program files\windowsapps",
                @"c:\users",
                userProfile,
                Path.Combine(userProfile, "desktop"),
                Path.Combine(userProfile, "downloads"),
                Path.Combine(userProfile, "documents"),
                Path.Combine(userProfile, "pictures"),
                Path.Combine(userProfile, "videos"),
                Path.Combine(userProfile, "music"),
                Path.Combine(userProfile, "appdata"),
                Path.Combine(userProfile, @"appdata\local"),
                Path.Combine(userProfile, @"appdata\local\programs"),
                Path.Combine(userProfile, @"appdata\local\temp"),
                Path.Combine(userProfile, @"appdata\roaming"),
                @"c:\programdata"
            ];
            if (broadRoots.Contains(lower)) return false;
            // Never sweep user Downloads/Temp/Desktop directly
            if (lower.StartsWith(Path.Combine(userProfile, "downloads") + "\\") ||
                lower.StartsWith(Path.Combine(userProfile, @"appdata\local\temp") + "\\"))
            {
                return false;
            }
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static List<string> ScanBaselineApps()
    {
        const int MaxTotalExes = 4000;
        const int MaxExesPerDir = 400;
        const int MaxDepth = 4;

        var approved = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var dirsToScan = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void TryAddExe(string? exePath, bool enqueueDir)
        {
            if (approved.Count >= MaxTotalExes || string.IsNullOrWhiteSpace(exePath)) return;
            string cleaned = exePath.Trim().Trim('"');
            int comma = cleaned.IndexOf(',');
            if (comma > 0) cleaned = cleaned[..comma].Trim().Trim('"');
            if (!cleaned.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return;

            string exe = Path.GetFileName(cleaned);
            string exeLower = exe.ToLowerInvariant();
            if (string.IsNullOrWhiteSpace(exe) || IsGenericInstallerExe(exeLower)) return;
            approved.Add(exeLower);

            if (enqueueDir)
            {
                try
                {
                    string? parent = Path.GetDirectoryName(cleaned);
                    if (IsSafeAppDirectory(parent)) dirsToScan.Add(parent!);
                }
                catch { }
            }
        }

        // 1. All currently running processes (no helper filter!)
        foreach (var proc in Process.GetProcesses())
        {
            try
            {
                string? path = proc.MainModule?.FileName;
                if (!string.IsNullOrWhiteSpace(path) &&
                    !path.StartsWith(@"C:\Windows\", StringComparison.OrdinalIgnoreCase))
                {
                    TryAddExe(path, enqueueDir: false);
                }
            }
            catch { }
        }

        // 2. Start Menu shortcuts + their safe parent directories
        string[] menuDirs =
        [
            Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms),
            Environment.GetFolderPath(Environment.SpecialFolder.Programs)
        ];
        try
        {
            var shellType = Type.GetTypeFromProgID("WScript.Shell");
            if (shellType is not null)
            {
                dynamic shell = Activator.CreateInstance(shellType)!;
                foreach (string dir in menuDirs)
                {
                    if (!Directory.Exists(dir)) continue;
                    foreach (string lnk in Directory.EnumerateFiles(dir, "*.lnk", SearchOption.AllDirectories))
                    {
                        try
                        {
                            dynamic sc = shell.CreateShortcut(lnk);
                            string target = (string?)sc.TargetPath ?? "";
                            TryAddExe(target, enqueueDir: true);
                        }
                        catch { }
                    }
                }
            }
        }
        catch { }

        // 3. Uninstall Registry DisplayIcon & InstallLocation
        (RegistryKey root, string sub)[] hives =
        [
            (Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            (Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
            (Registry.CurrentUser,  @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall")
        ];
        foreach (var (root, sub) in hives)
        {
            try
            {
                using var baseKey = root.OpenSubKey(sub);
                if (baseKey is null) continue;
                foreach (string name in baseKey.GetSubKeyNames())
                {
                    try
                    {
                        using var appKey = baseKey.OpenSubKey(name);
                        if (appKey is null) continue;
                        string? icon = appKey.GetValue("DisplayIcon") as string;
                        string? installLoc = appKey.GetValue("InstallLocation") as string;
                        TryAddExe(icon, enqueueDir: true);
                        if (IsSafeAppDirectory(installLoc)) dirsToScan.Add(installLoc!.Trim().Trim('"'));
                    }
                    catch { }
                }
            }
            catch { }
        }

        // 4. Enumerate existing .exe files inside safe installed-app folders (catches steamwebhelper.exe, etc.)
        foreach (string rootDir in dirsToScan)
        {
            if (approved.Count >= MaxTotalExes) break;
            int foundInDir = 0;
            var queue = new Queue<(string path, int depth)>();
            queue.Enqueue((rootDir, 0));
            while (queue.Count > 0 && foundInDir < MaxExesPerDir && approved.Count < MaxTotalExes)
            {
                var (cur, depth) = queue.Dequeue();
                try
                {
                    foreach (string f in Directory.EnumerateFiles(cur, "*.exe"))
                    {
                        TryAddExe(f, enqueueDir: false);
                        foundInDir++;
                        if (foundInDir >= MaxExesPerDir || approved.Count >= MaxTotalExes) break;
                    }
                    if (depth < MaxDepth && foundInDir < MaxExesPerDir)
                    {
                        foreach (string subDir in Directory.EnumerateDirectories(cur))
                        {
                            queue.Enqueue((subDir, depth + 1));
                        }
                    }
                }
                catch { }
            }
        }

        return approved.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static List<InstalledAppEntry> ScanInstalledApps()
    {
        var map = new Dictionary<string, (string name, string exe, string path, string iconHint)>(StringComparer.OrdinalIgnoreCase);

        void TryAdd(string? friendlyName, string? exePath, string? iconHint = null)
        {
            if (string.IsNullOrWhiteSpace(exePath)) return;
            exePath = exePath.Trim().Trim('"');
            int comma = exePath.IndexOf(',');
            if (comma > 0) exePath = exePath[..comma].Trim().Trim('"');
            if (!exePath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return;

            string exe = Path.GetFileName(exePath);
            string exeLower = exe.ToLowerInvariant();
            if (string.IsNullOrWhiteSpace(exe) || IsIgnoredExe(exeLower)) return;

            string name = string.IsNullOrWhiteSpace(friendlyName)
                ? Path.GetFileNameWithoutExtension(exe)
                : friendlyName.Trim();

            if (!map.ContainsKey(exeLower) ||
                map[exeLower].name.Equals(Path.GetFileNameWithoutExtension(exe), StringComparison.OrdinalIgnoreCase) ||
                (string.IsNullOrWhiteSpace(map[exeLower].iconHint) && !string.IsNullOrWhiteSpace(iconHint)))
            {
                map[exeLower] = (name, exe, exePath, iconHint ?? "");
            }
        }

        // 1. Scan Start Menu shortcuts (best friendly names -> exact exe + icon!)
        string[] menuDirs =
        [
            Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms),
            Environment.GetFolderPath(Environment.SpecialFolder.Programs)
        ];
        try
        {
            var shellType = Type.GetTypeFromProgID("WScript.Shell");
            if (shellType is not null)
            {
                dynamic shell = Activator.CreateInstance(shellType)!;
                foreach (string dir in menuDirs)
                {
                    if (!Directory.Exists(dir)) continue;
                    foreach (string lnk in Directory.EnumerateFiles(dir, "*.lnk", SearchOption.AllDirectories))
                    {
                        try
                        {
                            dynamic sc = shell.CreateShortcut(lnk);
                            string target = (string?)sc.TargetPath ?? "";
                            string iconLoc = (string?)sc.IconLocation ?? "";
                            if (iconLoc.StartsWith(",")) iconLoc = "";
                            TryAdd(Path.GetFileNameWithoutExtension(lnk), target, iconLoc);
                        }
                        catch { }
                    }
                }
            }
        }
        catch { }

        // 2. Scan Uninstall Registry Hives
        (RegistryKey root, string sub)[] hives =
        [
            (Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            (Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
            (Registry.CurrentUser,  @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall")
        ];
        foreach (var (root, sub) in hives)
        {
            try
            {
                using var baseKey = root.OpenSubKey(sub);
                if (baseKey is null) continue;
                foreach (string name in baseKey.GetSubKeyNames())
                {
                    try
                    {
                        using var appKey = baseKey.OpenSubKey(name);
                        if (appKey is null) continue;
                        string? disp = appKey.GetValue("DisplayName") as string;
                        string? icon = appKey.GetValue("DisplayIcon") as string;
                        if (!string.IsNullOrWhiteSpace(disp) && !string.IsNullOrWhiteSpace(icon))
                        {
                            TryAdd(disp, icon, icon);
                        }
                    }
                    catch { }
                }
            }
            catch { }
        }

        // 3. Scan currently running processes (catches portable/Store apps!)
        foreach (var proc in Process.GetProcesses())
        {
            try
            {
                string? path = proc.MainModule?.FileName;
                if (!string.IsNullOrWhiteSpace(path) &&
                    !path.StartsWith(@"C:\Windows\", StringComparison.OrdinalIgnoreCase))
                {
                    TryAdd(proc.ProcessName, path, path);
                }
            }
            catch { }
        }

        var arCulture = new System.Globalization.CultureInfo("ar");
        static bool StartsWithArabic(string name)
        {
            foreach (char ch in name)
            {
                if (!char.IsLetter(ch)) continue;
                return (ch >= '\u0600' && ch <= '\u06FF') ||
                       (ch >= '\u0750' && ch <= '\u077F') ||
                       (ch >= '\u08A0' && ch <= '\u08FF') ||
                       (ch >= '\uFB50' && ch <= '\uFDFF') ||
                       (ch >= '\uFE70' && ch <= '\uFEFF');
            }
            return false;
        }

        return map.Values
            .OrderBy(a => StartsWithArabic(a.name) ? 0 : 1)
            .ThenBy(a => a.name, StringComparer.Create(arCulture, ignoreCase: true))
            .Select(a => new InstalledAppEntry(a.name, a.exe, a.path, ExtractIconDataUri(a.iconHint, a.path)))
            .ToList();
    }
}
