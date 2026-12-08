using System.Threading;
using System.Windows;

namespace GlassVPN;

public partial class App : System.Windows.Application
{
    private Mutex? _mutex;
    private MainWindow? _mainWindow;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        if (e.Args.Any(a => a.Equals("--selftest", StringComparison.OrdinalIgnoreCase)))
        {
            RunSelfTest();
            return;
        }

        bool autoConnect = e.Args.Any(a => a.Equals("--connect", StringComparison.OrdinalIgnoreCase));
        bool forceTun = e.Args.Any(a => a.Equals("--tun", StringComparison.OrdinalIgnoreCase));

        // Brief wait if previous non-admin instance is exiting during UAC restart
        bool createdNew = false;
        for (int i = 0; i < 15; i++)
        {
            _mutex = new Mutex(true, "Global\\GlassVPN_SingleInstance_Mutex", out createdNew);
            if (createdNew) break;
            _mutex.Dispose();
            _mutex = null;
            Thread.Sleep(200);
        }

        if (!createdNew)
        {
            System.Windows.MessageBox.Show("GlassVPN is already running (check your system tray).", "GlassVPN", MessageBoxButton.OK, MessageBoxImage.Information);
            Shutdown();
            return;
        }

        _mainWindow = new MainWindow(autoConnect, forceTun);
        MainWindow = _mainWindow;
        _mainWindow.Show();
    }

    private async void RunSelfTest()
    {
        var ss = new Services.SettingsService();
        var logFile = System.IO.Path.Combine(ss.DataDir, "selftest.txt");
        try
        {
            var settings = ss.Load();
            var sub = new Services.SubscriptionService();
            var res = await sub.FetchAsync(settings.SubscriptionUrl);
            settings.Nodes = res.Nodes;
            settings.QuotaRemaining = res.QuotaRemaining;
            settings.QuotaPercent = res.QuotaPercent;
            settings.ExpiryDate = res.ExpiryDate;
            settings.LastUpdated = DateTime.Now;
            settings.SelectedNodeId = res.Nodes.FirstOrDefault(n => n.Name.Contains("美国W01"))?.Id ?? res.Nodes.FirstOrDefault()?.Id;
            ss.Save(settings);

            using var sb = new Services.SingBoxService(ss);
            var results = new List<string>
            {
                $"Fetched {res.Nodes.Count} nodes | Quota: {res.QuotaRemaining} ({res.QuotaPercent}%) | Expiry: {res.ExpiryDate}",
                $"Selected: {settings.Nodes.FirstOrDefault(n => n.Id == settings.SelectedNodeId)?.Name}"
            };

            foreach (var mode in new[] { "global", "rule" })
            {
                settings.TunEnabled = true;
                settings.RoutingMode = mode;
                settings.BypassTailscale = true;
                var json = sb.BuildConfigJson(settings);
                var testCfg = System.IO.Path.Combine(ss.DataDir, $"test-{mode}.json");
                await System.IO.File.WriteAllTextAsync(testCfg, json);
                var psi = new System.Diagnostics.ProcessStartInfo
                {
                    FileName = sb.SingBoxPath,
                    Arguments = $"check -c \"{testCfg}\"",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardError = true,
                    RedirectStandardOutput = true
                };
                using var p = System.Diagnostics.Process.Start(psi)!;
                var err = await p.StandardError.ReadToEndAsync();
                await p.WaitForExitAsync();
                results.Add($"Mode={mode} TUN check exit={p.ExitCode} stderr={err.Trim()}");
                System.IO.File.Delete(testCfg);
            }

            // Restore default TunEnabled=false for standard launch
            settings.TunEnabled = false;
            settings.RoutingMode = "global";
            ss.Save(settings);

            await System.IO.File.WriteAllLinesAsync(logFile, results);
        }
        catch (Exception ex)
        {
            await System.IO.File.WriteAllTextAsync(logFile, $"ERROR: {ex}");
        }
        finally
        {
            Shutdown();
        }
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _mainWindow?.ShutdownCleanly();
        try { _mutex?.ReleaseMutex(); } catch { }
        _mutex?.Dispose();
        base.OnExit(e);
    }
}
