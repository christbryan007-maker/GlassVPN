using System.ComponentModel;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using GlassVPN.Models;
using GlassVPN.Services;
using Microsoft.Web.WebView2.Core;
using Forms = System.Windows.Forms;

namespace GlassVPN;

public partial class MainWindow : Window
{
    private readonly SettingsService _settingsService = new();
    private readonly SubscriptionService _subService = new();
    private readonly SingBoxService _singBox;
    private AppSettings _settings;

    private readonly bool _autoConnectOnStart;
    private readonly bool _forceTunOnStart;

    private bool _connecting;
    private string? _lastError;
    private string? _tailscaleStatus;
    private long _upBps;
    private long _downBps;
    private bool _isShuttingDown;

    private readonly DispatcherTimer _uiTimer;
    private Forms.NotifyIcon? _trayIcon;
    private Forms.ToolStripMenuItem? _trayConnectItem;

    private static readonly JsonSerializerOptions CamelJson = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    public MainWindow(bool autoConnectOnStart = false, bool forceTunOnStart = false)
    {
        InitializeComponent();
        _autoConnectOnStart = autoConnectOnStart;
        _forceTunOnStart = forceTunOnStart;

        _singBox = new SingBoxService(_settingsService);
        _settings = _settingsService.Load();

        if (_forceTunOnStart && AdminHelper.IsAdministrator())
        {
            _settings.TunEnabled = true;
            _settingsService.Save(_settings);
        }
        else if (_settings.TunEnabled && !AdminHelper.IsAdministrator())
        {
            // Keep UI honest when launched without elevation
            _settings.TunEnabled = false;
        }

        _singBox.OnTraffic += (up, down) =>
        {
            _upBps = up;
            _downBps = down;
        };

        _singBox.OnUnexpectedExit += reason =>
        {
            Dispatcher.Invoke(() =>
            {
                SystemProxyService.Disable();
                _lastError = reason;
                UpdateTrayStatus();
                PushState();
            });
        };

        _uiTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _uiTimer.Tick += (_, _) =>
        {
            if (_singBox.IsRunning)
            {
                PushState();
            }
        };
        _uiTimer.Start();

        SetupWindowIcon();
        SetupTrayIcon();

        SourceInitialized += OnSourceInitialized;
        Loaded += OnLoaded;
        Closing += OnClosing;
    }

    private void OnSourceInitialized(object? sender, EventArgs e)
    {
        var hwnd = new WindowInteropHelper(this).Handle;
        var source = HwndSource.FromHwnd(hwnd);
        if (source?.CompositionTarget != null)
        {
            source.CompositionTarget.BackgroundColor = Colors.Transparent;
        }
        DwmHelper.ApplyLiquidGlassBackdrop(hwnd);
    }

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        try
        {
            var userDataDir = Path.Combine(_settingsService.DataDir, "webview2");
            var env = await CoreWebView2Environment.CreateAsync(null, userDataDir);
            await WebView.EnsureCoreWebView2Async(env);

            WebView.DefaultBackgroundColor = System.Drawing.Color.Transparent;
            var s = WebView.CoreWebView2.Settings;
            s.AreDefaultContextMenusEnabled = false;
            s.IsStatusBarEnabled = false;
            s.AreDevToolsEnabled = false;
            s.IsZoomControlEnabled = false;

            WebView.CoreWebView2.WebMessageReceived += OnWebMessageReceived;
            WebView.CoreWebView2.NavigationCompleted += async (_, _) =>
            {
                PushState();
                if (_settings.Nodes.Count == 0 && !string.IsNullOrWhiteSpace(_settings.SubscriptionUrl))
                {
                    await RefreshSubscriptionAsync(_settings.SubscriptionUrl);
                }
                if (_autoConnectOnStart && _settings.Nodes.Count > 0)
                {
                    await ConnectAsync();
                }
                _ = CheckTailscaleStatusAsync();
            };

            string html;
            using (var stream = typeof(MainWindow).Assembly.GetManifestResourceStream("GlassVPN.index.html")
                                ?? throw new FileNotFoundException("Embedded UI resource not found."))
            using (var reader = new StreamReader(stream))
            {
                html = reader.ReadToEnd();
            }

            using (var logoStream = typeof(MainWindow).Assembly.GetManifestResourceStream("GlassVPN.app.png"))
            {
                if (logoStream != null)
                {
                    using var ms = new MemoryStream();
                    logoStream.CopyTo(ms);
                    var dataUri = "data:image/png;base64," + Convert.ToBase64String(ms.ToArray());
                    html = html.Replace("__LOGO_DATA_URI__", dataUri);
                }
            }
            WebView.CoreWebView2.NavigateToString(html);
        }
        catch (Exception ex)
        {
            System.Windows.MessageBox.Show($"Failed to initialize UI: {ex.Message}", "GlassVPN", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private async void OnWebMessageReceived(object? sender, CoreWebView2WebMessageReceivedEventArgs e)
    {
        try
        {
            using var doc = JsonDocument.Parse(e.WebMessageAsJson);
            var root = doc.RootElement;
            var type = root.GetProperty("type").GetString() ?? "";

            switch (type)
            {
                case "drag":
                    DwmHelper.StartWindowDrag(new WindowInteropHelper(this).Handle);
                    break;

                case "minimize":
                    WindowState = WindowState.Minimized;
                    break;

                case "hideToTray":
                    Hide();
                    break;

                case "close":
                    ShutdownCleanly();
                    System.Windows.Application.Current.Shutdown();
                    break;

                case "getState":
                    PushState();
                    break;

                case "toggleConnect":
                    if (_singBox.IsRunning)
                        Disconnect();
                    else
                        await ConnectAsync();
                    break;

                case "selectNode":
                {
                    var id = root.GetProperty("id").GetString();
                    if (!string.IsNullOrEmpty(id) && _settings.Nodes.Any(n => n.Id == id))
                    {
                        _settings.SelectedNodeId = id;
                        _settingsService.Save(_settings);
                        if (_singBox.IsRunning)
                        {
                            await _singBox.SwitchNodeLiveAsync(id);
                        }
                        PushState();
                    }
                    break;
                }

                case "toggleTun":
                {
                    bool wantTun = root.GetProperty("enabled").GetBoolean();
                    if (wantTun && !AdminHelper.IsAdministrator())
                    {
                        // Elevate cleanly and reconnect in TUN mode
                        bool wasConnected = _singBox.IsRunning;
                        Disconnect();
                        var args = wasConnected ? "--tun --connect" : "--tun";
                        if (AdminHelper.RestartAsAdmin(args))
                        {
                            ShutdownCleanly();
                            System.Windows.Application.Current.Shutdown();
                            return;
                        }
                        _lastError = "Administrator permission is required to enable TUN mode.";
                        PushState();
                        break;
                    }

                    _settings.TunEnabled = wantTun;
                    _settingsService.Save(_settings);
                    if (_singBox.IsRunning)
                    {
                        await ConnectAsync();
                    }
                    else
                    {
                        PushState();
                    }
                    break;
                }

                case "toggleSystemProxy":
                {
                    _settings.SystemProxyEnabled = root.GetProperty("enabled").GetBoolean();
                    _settingsService.Save(_settings);
                    if (_singBox.IsRunning && !_settings.TunEnabled)
                    {
                        if (_settings.SystemProxyEnabled)
                            SystemProxyService.Enable(_settings.MixedPort);
                        else
                            SystemProxyService.Disable();
                    }
                    PushState();
                    break;
                }

                case "setRoutingMode":
                {
                    var mode = root.GetProperty("mode").GetString() ?? "global";
                    _settings.RoutingMode = mode == "rule" ? "rule" : "global";
                    _settingsService.Save(_settings);
                    if (_singBox.IsRunning)
                    {
                        await ConnectAsync();
                    }
                    else
                    {
                        PushState();
                    }
                    break;
                }

                case "toggleBypassTailscale":
                {
                    _settings.BypassTailscale = root.GetProperty("enabled").GetBoolean();
                    _settingsService.Save(_settings);
                    if (_singBox.IsRunning)
                    {
                        await ConnectAsync();
                    }
                    else
                    {
                        PushState();
                    }
                    break;
                }

                case "refreshSubscription":
                {
                    var url = root.TryGetProperty("url", out var u) && !string.IsNullOrWhiteSpace(u.GetString())
                        ? u.GetString()!.Trim()
                        : _settings.SubscriptionUrl;
                    await RefreshSubscriptionAsync(url);
                    break;
                }

                case "pingAll":
                    await PingAllNodesAsync();
                    break;

                case "checkTailscale":
                    await CheckTailscaleStatusAsync();
                    break;
            }
        }
        catch (Exception ex)
        {
            _lastError = ex.Message;
            PushState();
        }
    }

    private async Task ConnectAsync()
    {
        if (_connecting) return;
        _connecting = true;
        _lastError = null;
        PushState();

        try
        {
            if (_settings.Nodes.Count == 0)
            {
                await RefreshSubscriptionAsync(_settings.SubscriptionUrl);
            }

            if (_settings.Nodes.Count == 0)
            {
                throw new InvalidOperationException("No servers loaded. Check your subscription URL.");
            }

            if (string.IsNullOrEmpty(_settings.SelectedNodeId) || !_settings.Nodes.Any(n => n.Id == _settings.SelectedNodeId))
            {
                var preferred = _settings.Nodes.FirstOrDefault(n => n.Name.Contains("美国W01"))
                                ?? _settings.Nodes.FirstOrDefault(n => n.IsIepl)
                                ?? _settings.Nodes[0];
                _settings.SelectedNodeId = preferred.Id;
                _settingsService.Save(_settings);
            }

            await _singBox.StartAsync(_settings);

            if (!_settings.TunEnabled && _settings.SystemProxyEnabled)
            {
                SystemProxyService.Enable(_settings.MixedPort);
            }
            else
            {
                SystemProxyService.Disable();
            }

            _ = Task.Run(async () =>
            {
                await Task.Delay(1200);
                await CheckTailscaleStatusAsync();
            });
        }
        catch (Exception ex)
        {
            _singBox.Stop();
            SystemProxyService.Disable();
            _lastError = ex.Message;
        }
        finally
        {
            _connecting = false;
            UpdateTrayStatus();
            PushState();
        }
    }

    private void Disconnect()
    {
        _singBox.Stop();
        SystemProxyService.Disable();
        _upBps = 0;
        _downBps = 0;
        _lastError = null;
        UpdateTrayStatus();
        PushState();
    }

    private async Task RefreshSubscriptionAsync(string url)
    {
        _lastError = null;
        PostEvent("busy", new { kind = "sub", active = true });
        try
        {
            var prevName = _settings.Nodes.FirstOrDefault(n => n.Id == _settings.SelectedNodeId)?.Name;
            var res = await _subService.FetchAsync(url);

            _settings.SubscriptionUrl = url;
            _settings.Nodes = res.Nodes;
            _settings.QuotaRemaining = res.QuotaRemaining ?? _settings.QuotaRemaining;
            _settings.QuotaPercent = res.QuotaPercent ?? _settings.QuotaPercent;
            _settings.ExpiryDate = res.ExpiryDate ?? _settings.ExpiryDate;
            _settings.LastUpdated = DateTime.Now;

            var matched = !string.IsNullOrEmpty(prevName)
                ? res.Nodes.FirstOrDefault(n => n.Name == prevName)
                : res.Nodes.FirstOrDefault(n => n.Name.Contains("美国W01"));

            _settings.SelectedNodeId = matched?.Id ?? res.Nodes.FirstOrDefault()?.Id;
            _settingsService.Save(_settings);

            if (_singBox.IsRunning)
            {
                await ConnectAsync();
            }
        }
        catch (Exception ex)
        {
            _lastError = $"Subscription update failed: {ex.Message}";
        }
        finally
        {
            PostEvent("busy", new { kind = "sub", active = false });
            PushState();
        }
    }

    private async Task PingAllNodesAsync()
    {
        PostEvent("busy", new { kind = "ping", active = true });
        try
        {
            using var sem = new SemaphoreSlim(12);
            var tasks = _settings.Nodes.Select(async node =>
            {
                await sem.WaitAsync();
                try
                {
                    node.LatencyMs = await SubscriptionService.PingTcpAsync(node);
                }
                finally
                {
                    sem.Release();
                }
            });
            await Task.WhenAll(tasks);
            _settingsService.Save(_settings);
        }
        finally
        {
            PostEvent("busy", new { kind = "ping", active = false });
            PushState();
        }
    }

    private async Task CheckTailscaleStatusAsync()
    {
        var status = await SingBoxService.CheckTailscaleAsync();
        Dispatcher.Invoke(() =>
        {
            _tailscaleStatus = status;
            PushState();
        });
    }

    private void PushState()
    {
        if (WebView?.CoreWebView2 == null) return;

        long secs = _singBox.ConnectedSince.HasValue
            ? Math.Max(0, (long)(DateTime.UtcNow - _singBox.ConnectedSince.Value).TotalSeconds)
            : 0;

        var dto = new UiStateDto
        {
            Connected = _singBox.IsRunning,
            Connecting = _connecting,
            IsAdmin = AdminHelper.IsAdministrator(),
            TunEnabled = _settings.TunEnabled,
            SystemProxyEnabled = _settings.SystemProxyEnabled,
            RoutingMode = _settings.RoutingMode,
            BypassTailscale = _settings.BypassTailscale,
            SubscriptionUrl = _settings.SubscriptionUrl,
            SelectedNodeId = _settings.SelectedNodeId,
            QuotaRemaining = _settings.QuotaRemaining,
            QuotaPercent = _settings.QuotaPercent,
            ExpiryDate = _settings.ExpiryDate,
            LastUpdated = _settings.LastUpdated?.ToString("MMM dd, HH:mm"),
            ErrorMessage = _lastError,
            TailscaleStatus = _tailscaleStatus,
            UpBytesPerSec = _upBps,
            DownBytesPerSec = _downBps,
            SessionSeconds = secs,
            Nodes = _settings.Nodes.Select(SafeNodeDto.From).ToList(),
            RecentLogs = _singBox.GetRecentLogs()
        };

        PostEvent("state", dto);
    }

    private void PostEvent(string type, object payload)
    {
        if (WebView?.CoreWebView2 == null) return;
        try
        {
            var json = JsonSerializer.Serialize(new { type, payload }, CamelJson);
            WebView.CoreWebView2.PostWebMessageAsJson(json);
        }
        catch { }
    }

    private void SetupTrayIcon()
    {
        var menu = new Forms.ContextMenuStrip();
        var showItem = new Forms.ToolStripMenuItem("Show GlassVPN", null, (_, _) => RestoreWindow());
        _trayConnectItem = new Forms.ToolStripMenuItem("Connect", null, async (_, _) =>
        {
            if (_singBox.IsRunning) Disconnect();
            else await ConnectAsync();
        });
        var quitItem = new Forms.ToolStripMenuItem("Quit GlassVPN", null, (_, _) =>
        {
            ShutdownCleanly();
            System.Windows.Application.Current.Shutdown();
        });

        menu.Items.Add(showItem);
        menu.Items.Add(_trayConnectItem);
        menu.Items.Add(new Forms.ToolStripSeparator());
        menu.Items.Add(quitItem);

        _trayIcon = new Forms.NotifyIcon
        {
            Icon = CreateOrbIcon(connected: false),
            Text = "GlassVPN — Disconnected",
            Visible = true,
            ContextMenuStrip = menu
        };
        _trayIcon.MouseClick += (_, args) =>
        {
            if (args.Button == Forms.MouseButtons.Left) RestoreWindow();
        };
    }

    private void UpdateTrayStatus()
    {
        if (_trayIcon == null) return;
        bool on = _singBox.IsRunning;
        var oldIcon = _trayIcon.Icon;
        _trayIcon.Icon = CreateOrbIcon(on);
        oldIcon?.Dispose();
        _trayIcon.Text = on
            ? $"GlassVPN — Connected ({(_settings.TunEnabled ? "TUN" : "Proxy")})"
            : "GlassVPN — Disconnected";
        if (_trayConnectItem != null)
            _trayConnectItem.Text = on ? "Disconnect" : "Connect";
    }

    private void SetupWindowIcon()
    {
        try
        {
            using var stream = typeof(MainWindow).Assembly.GetManifestResourceStream("GlassVPN.app.ico");
            if (stream != null)
            {
                Icon = BitmapFrame.Create(stream, BitmapCreateOptions.None, BitmapCacheOption.OnLoad);
            }
        }
        catch { }
    }

    private static System.Drawing.Icon CreateOrbIcon(bool connected)
    {
        try
        {
            using var pngStream = typeof(MainWindow).Assembly.GetManifestResourceStream("GlassVPN.app.png");
            if (pngStream != null)
            {
                using var src = new Bitmap(pngStream);
                using var bmp = new Bitmap(32, 32);
                using var g = Graphics.FromImage(bmp);
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                g.Clear(System.Drawing.Color.Transparent);
                g.DrawImage(src, 0, 0, 32, 32);

                if (connected)
                {
                    using var bg = new SolidBrush(System.Drawing.Color.FromArgb(235, 10, 22, 26));
                    g.FillEllipse(bg, 19, 19, 12, 12);
                    using var dot = new SolidBrush(System.Drawing.Color.FromArgb(255, 48, 232, 191));
                    g.FillEllipse(dot, 21, 21, 8, 8);
                }

                return System.Drawing.Icon.FromHandle(bmp.GetHicon());
            }
        }
        catch { }

        using var fallback = new Bitmap(32, 32);
        using var fg = Graphics.FromImage(fallback);
        fg.SmoothingMode = SmoothingMode.AntiAlias;
        using var brush = new SolidBrush(connected ? System.Drawing.Color.MediumSpringGreen : System.Drawing.Color.CornflowerBlue);
        fg.FillEllipse(brush, 4, 4, 24, 24);
        return System.Drawing.Icon.FromHandle(fallback.GetHicon());
    }

    private void RestoreWindow()
    {
        Show();
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        Activate();
    }

    private void OnClosing(object? sender, CancelEventArgs e)
    {
        if (!_isShuttingDown)
        {
            // Close button hides to tray cleanly when connected; or quits when closed via explicit close
            e.Cancel = true;
            Hide();
        }
    }

    public void ShutdownCleanly()
    {
        if (_isShuttingDown) return;
        _isShuttingDown = true;
        _uiTimer.Stop();
        _singBox.Dispose();
        SystemProxyService.Disable();
        if (_trayIcon != null)
        {
            _trayIcon.Visible = false;
            _trayIcon.Dispose();
            _trayIcon = null;
        }
    }
}
