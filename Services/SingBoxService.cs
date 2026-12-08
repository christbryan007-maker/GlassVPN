using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using GlassVPN.Models;

namespace GlassVPN.Services;

public class SingBoxService : IDisposable
{
    private readonly SettingsService _settingsService;
    private readonly object _logLock = new();
    private readonly Queue<string> _logs = new();
    private Process? _process;
    private CancellationTokenSource? _trafficCts;
    private string _apiSecret = "";
    private int _apiPort = 10829;
    private readonly HttpClient _apiHttp = new() { Timeout = TimeSpan.FromSeconds(4) };

    public bool IsRunning => _process != null && !_process.HasExited;
    public DateTime? ConnectedSince { get; private set; }
    public event Action<long, long>? OnTraffic;
    public event Action<string>? OnUnexpectedExit;

    public SingBoxService(SettingsService settingsService)
    {
        _settingsService = settingsService;
    }

    public string SingBoxPath => Path.Combine(_settingsService.CoreDir, "sing-box.exe");
    public string RuntimeConfigPath => Path.Combine(_settingsService.DataDir, "runtime-config.json");

    public List<string> GetRecentLogs()
    {
        lock (_logLock)
        {
            return _logs.ToList();
        }
    }

    private void AddLog(string line)
    {
        if (string.IsNullOrWhiteSpace(line)) return;
        lock (_logLock)
        {
            _logs.Enqueue($"[{DateTime.Now:HH:mm:ss}] {line.Trim()}");
            while (_logs.Count > 80) _logs.Dequeue();
        }
    }

    public string BuildConfigJson(AppSettings settings)
    {
        if (settings.Nodes.Count == 0)
            throw new InvalidOperationException("No server nodes available. Refresh your subscription first.");

        _apiSecret = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
        _apiPort = settings.ClashApiPort;

        var selectedId = settings.SelectedNodeId;
        if (string.IsNullOrWhiteSpace(selectedId) || !settings.Nodes.Any(n => n.Id == selectedId))
        {
            selectedId = settings.Nodes[0].Id;
        }

        var inbounds = new List<object>
        {
            new Dictionary<string, object>
            {
                ["type"] = "mixed",
                ["tag"] = "mixed-in",
                ["listen"] = "127.0.0.1",
                ["listen_port"] = settings.MixedPort
            }
        };

        if (settings.TunEnabled)
        {
            var tunInbound = new Dictionary<string, object>
            {
                ["type"] = "tun",
                ["tag"] = "tun-in",
                ["interface_name"] = "GlassVPN",
                ["address"] = new[] { "172.19.0.1/30" },
                ["mtu"] = 9000,
                ["auto_route"] = true,
                ["strict_route"] = false,
                ["stack"] = "gvisor"
            };

            var excludeAddrs = new List<string>
            {
                "192.168.0.0/16",
                "10.0.0.0/8",
                "172.16.0.0/12",
                "127.0.0.0/8"
            };
            if (settings.BypassTailscale)
            {
                excludeAddrs.Insert(0, "100.64.0.0/10");
                excludeAddrs.Insert(1, "fd7a:115c:a1e0::/48");
            }
            tunInbound["route_exclude_address"] = excludeAddrs;
            inbounds.Add(tunInbound);
        }

        // Build outbounds: selector "proxy" + all nodes + "direct"
        var outbounds = new List<object>
        {
            new Dictionary<string, object>
            {
                ["type"] = "selector",
                ["tag"] = "proxy",
                ["outbounds"] = settings.Nodes.Select(n => n.Id).ToArray(),
                ["default"] = selectedId,
                ["interrupt_exist_connections"] = false
            }
        };

        foreach (var node in settings.Nodes)
        {
            if (node.Protocol == "ss")
            {
                outbounds.Add(new Dictionary<string, object>
                {
                    ["type"] = "shadowsocks",
                    ["tag"] = node.Id,
                    ["server"] = node.Server,
                    ["server_port"] = node.Port,
                    ["method"] = node.Method,
                    ["password"] = node.Password
                });
            }
            else if (node.Protocol == "vmess")
            {
                var ob = new Dictionary<string, object>
                {
                    ["type"] = "vmess",
                    ["tag"] = node.Id,
                    ["server"] = node.Server,
                    ["server_port"] = node.Port,
                    ["uuid"] = node.Password,
                    ["security"] = string.IsNullOrWhiteSpace(node.Method) ? "auto" : node.Method,
                    ["alter_id"] = node.AlterId
                };

                if (node.Network == "ws")
                {
                    var transport = new Dictionary<string, object>
                    {
                        ["type"] = "ws",
                        ["path"] = string.IsNullOrWhiteSpace(node.Path) ? "/" : node.Path
                    };
                    if (!string.IsNullOrWhiteSpace(node.Host))
                    {
                        transport["headers"] = new Dictionary<string, string> { ["Host"] = node.Host };
                    }
                    ob["transport"] = transport;
                }

                if (node.Tls)
                {
                    var tls = new Dictionary<string, object>
                    {
                        ["enabled"] = true,
                        ["server_name"] = !string.IsNullOrWhiteSpace(node.Sni) ? node.Sni : (!string.IsNullOrWhiteSpace(node.Host) ? node.Host : node.Server)
                    };
                    ob["tls"] = tls;
                }

                outbounds.Add(ob);
            }
        }

        outbounds.Add(new Dictionary<string, object>
        {
            ["type"] = "direct",
            ["tag"] = "direct"
        });

        // Routing rules (sing-box 1.11 modern rule actions)
        var routeRules = new List<object>
        {
            new Dictionary<string, object> { ["action"] = "sniff" },
            new Dictionary<string, object> { ["protocol"] = "dns", ["action"] = "hijack-dns" }
        };

        if (settings.BypassTailscale)
        {
            routeRules.Add(new Dictionary<string, object>
            {
                ["process_name"] = new[] { "tailscaled.exe", "tailscale-ipn.exe", "tailscale.exe" },
                ["outbound"] = "direct"
            });
            routeRules.Add(new Dictionary<string, object>
            {
                ["ip_cidr"] = new[] { "100.64.0.0/10", "fd7a:115c:a1e0::/48" },
                ["outbound"] = "direct"
            });
            routeRules.Add(new Dictionary<string, object>
            {
                ["domain_suffix"] = new[] { "tailscale.com", "tailscale.io", "ts.net" },
                ["outbound"] = "direct"
            });
        }

        routeRules.Add(new Dictionary<string, object>
        {
            ["ip_is_private"] = true,
            ["outbound"] = "direct"
        });

        var ruleSets = new List<object>();
        var dnsRules = new List<object>
        {
            new Dictionary<string, object>
            {
                ["outbound"] = "any",
                ["server"] = "local"
            }
        };

        if (settings.BypassTailscale)
        {
            dnsRules.Add(new Dictionary<string, object>
            {
                ["domain_suffix"] = new[] { "tailscale.com", "tailscale.io", "ts.net" },
                ["server"] = "local"
            });
        }

        var srssDir = Path.Combine(_settingsService.CoreDir, "srss");
        var geoipCn = Path.Combine(srssDir, "geoip-cn.srs");
        var geositeCn = Path.Combine(srssDir, "geosite-cn.srs");

        if (settings.RoutingMode == "rule" && File.Exists(geoipCn) && File.Exists(geositeCn))
        {
            ruleSets.Add(new Dictionary<string, object>
            {
                ["tag"] = "geoip-cn",
                ["type"] = "local",
                ["format"] = "binary",
                ["path"] = geoipCn
            });
            ruleSets.Add(new Dictionary<string, object>
            {
                ["tag"] = "geosite-cn",
                ["type"] = "local",
                ["format"] = "binary",
                ["path"] = geositeCn
            });

            routeRules.Add(new Dictionary<string, object>
            {
                ["rule_set"] = new[] { "geoip-cn", "geosite-cn" },
                ["outbound"] = "direct"
            });

            dnsRules.Add(new Dictionary<string, object>
            {
                ["rule_set"] = new[] { "geosite-cn" },
                ["server"] = "local"
            });
        }

        var routeObj = new Dictionary<string, object>
        {
            ["auto_detect_interface"] = true,
            ["rules"] = routeRules,
            ["final"] = "proxy"
        };
        if (ruleSets.Count > 0)
        {
            routeObj["rule_set"] = ruleSets;
        }

        var config = new Dictionary<string, object>
        {
            ["log"] = new Dictionary<string, object>
            {
                ["level"] = "warn",
                ["timestamp"] = true
            },
            ["dns"] = new Dictionary<string, object>
            {
                ["servers"] = new object[]
                {
                    new Dictionary<string, object>
                    {
                        ["tag"] = "remote",
                        ["address"] = "tcp://8.8.8.8",
                        ["strategy"] = "prefer_ipv4",
                        ["detour"] = "proxy"
                    },
                    new Dictionary<string, object>
                    {
                        ["tag"] = "local",
                        ["address"] = "223.5.5.5",
                        ["strategy"] = "prefer_ipv4",
                        ["detour"] = "direct"
                    }
                },
                ["rules"] = dnsRules,
                ["final"] = "remote"
            },
            ["inbounds"] = inbounds,
            ["outbounds"] = outbounds,
            ["route"] = routeObj,
            ["experimental"] = new Dictionary<string, object>
            {
                ["cache_file"] = new Dictionary<string, object>
                {
                    ["enabled"] = true,
                    ["path"] = Path.Combine(_settingsService.DataDir, "cache.db")
                },
                ["clash_api"] = new Dictionary<string, object>
                {
                    ["external_controller"] = $"127.0.0.1:{settings.ClashApiPort}",
                    ["secret"] = _apiSecret
                }
            }
        };

        return JsonSerializer.Serialize(config, new JsonSerializerOptions { WriteIndented = true });
    }

    public async Task StartAsync(AppSettings settings)
    {
        Stop();

        if (!File.Exists(SingBoxPath))
            throw new FileNotFoundException($"sing-box.exe not found at {SingBoxPath}");

        var configJson = BuildConfigJson(settings);
        await File.WriteAllTextAsync(RuntimeConfigPath, configJson, new UTF8Encoding(false));

        // Validate config before starting
        var checkError = await ValidateConfigAsync(RuntimeConfigPath);
        if (!string.IsNullOrEmpty(checkError))
            throw new InvalidOperationException($"Config validation failed: {checkError}");

        var psi = new ProcessStartInfo
        {
            FileName = SingBoxPath,
            Arguments = $"run -c \"{RuntimeConfigPath}\"",
            WorkingDirectory = _settingsService.CoreDir,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };

        var proc = new Process { StartInfo = psi, EnableRaisingEvents = true };
        proc.OutputDataReceived += (_, e) => { if (e.Data != null) AddLog(e.Data); };
        proc.ErrorDataReceived += (_, e) => { if (e.Data != null) AddLog(e.Data); };
        proc.Exited += (_, _) =>
        {
            if (_process == proc)
            {
                ConnectedSince = null;
                StopTrafficMonitor();
                var lastLog = GetRecentLogs().LastOrDefault() ?? "sing-box exited unexpectedly";
                OnUnexpectedExit?.Invoke(lastLog);
            }
        };

        proc.Start();
        proc.BeginOutputReadLine();
        proc.BeginErrorReadLine();
        _process = proc;

        // Wait up to 3 seconds for Clash API to come up
        bool ready = false;
        for (int i = 0; i < 15; i++)
        {
            if (proc.HasExited)
            {
                var err = string.Join(" | ", GetRecentLogs().TakeLast(3));
                throw new InvalidOperationException($"sing-box stopped on startup: {err}");
            }
            if (await PingClashApiAsync())
            {
                ready = true;
                break;
            }
            await Task.Delay(200);
        }

        if (!ready)
        {
            Stop();
            throw new InvalidOperationException("sing-box did not become ready in time.");
        }

        ConnectedSince = DateTime.UtcNow;
        AddLog($"Connected ({(settings.TunEnabled ? "TUN + Mixed" : "System Proxy")}, mode={settings.RoutingMode}, tailscale-bypass={settings.BypassTailscale})");
        StartTrafficMonitor();
    }

    private async Task<string?> ValidateConfigAsync(string configPath)
    {
        var psi = new ProcessStartInfo
        {
            FileName = SingBoxPath,
            Arguments = $"check -c \"{configPath}\"",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardError = true,
            RedirectStandardOutput = true
        };
        using var p = Process.Start(psi);
        if (p == null) return "Could not start sing-box check";
        var stderr = await p.StandardError.ReadToEndAsync();
        await p.WaitForExitAsync();
        var cleanErr = System.Text.RegularExpressions.Regex.Replace(stderr, @"\x1B\[[0-9;]*[A-Za-z]", "").Trim();
        return p.ExitCode == 0 ? null : cleanErr;
    }

    private async Task<bool> PingClashApiAsync()
    {
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{_apiPort}/version");
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _apiSecret);
            using var resp = await _apiHttp.SendAsync(req);
            return resp.IsSuccessStatusCode;
        }
        catch
        {
            return false;
        }
    }

    public async Task<bool> SwitchNodeLiveAsync(string nodeId)
    {
        if (!IsRunning) return false;
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Put, $"http://127.0.0.1:{_apiPort}/proxies/proxy");
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _apiSecret);
            req.Content = new StringContent(JsonSerializer.Serialize(new { name = nodeId }), Encoding.UTF8, "application/json");
            using var resp = await _apiHttp.SendAsync(req);
            if (resp.IsSuccessStatusCode)
            {
                AddLog($"Switched active node -> {nodeId}");
                return true;
            }
        }
        catch { }
        return false;
    }

    private void StartTrafficMonitor()
    {
        StopTrafficMonitor();
        _trafficCts = new CancellationTokenSource();
        var ct = _trafficCts.Token;

        _ = Task.Run(async () =>
        {
            try
            {
                using var ws = new ClientWebSocket();
                var uri = new Uri($"ws://127.0.0.1:{_apiPort}/traffic?token={_apiSecret}");
                await ws.ConnectAsync(uri, ct);
                var buf = new byte[4096];
                while (ws.State == WebSocketState.Open && !ct.IsCancellationRequested)
                {
                    var res = await ws.ReceiveAsync(buf, ct);
                    if (res.MessageType == WebSocketMessageType.Close) break;
                    var msg = Encoding.UTF8.GetString(buf, 0, res.Count);
                    using var doc = JsonDocument.Parse(msg);
                    long up = doc.RootElement.TryGetProperty("up", out var u) ? u.GetInt64() : 0;
                    long down = doc.RootElement.TryGetProperty("down", out var d) ? d.GetInt64() : 0;
                    OnTraffic?.Invoke(up, down);
                }
            }
            catch { }
        }, ct);
    }

    private void StopTrafficMonitor()
    {
        try { _trafficCts?.Cancel(); } catch { }
        _trafficCts?.Dispose();
        _trafficCts = null;
        OnTraffic?.Invoke(0, 0);
    }

    public void Stop()
    {
        StopTrafficMonitor();
        ConnectedSince = null;
        var proc = _process;
        _process = null;
        if (proc != null)
        {
            try
            {
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                    proc.WaitForExit(2000);
                }
            }
            catch { }
            finally
            {
                proc.Dispose();
            }
            AddLog("Disconnected.");
        }
    }

    public static async Task<string> CheckTailscaleAsync()
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "tailscale",
                Arguments = "netcheck",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using var p = Process.Start(psi);
            if (p == null) return "Tailscale CLI not found";
            var output = await p.StandardOutput.ReadToEndAsync();
            await p.WaitForExitAsync();

            var udpTrue = output.Contains("UDP: true", StringComparison.OrdinalIgnoreCase);
            var udpFalse = output.Contains("UDP: false", StringComparison.OrdinalIgnoreCase);
            if (udpTrue) return "Direct UDP OK";
            if (udpFalse) return "Relay only (UDP blocked)";
            return "Active";
        }
        catch
        {
            return "Not detected";
        }
    }

    public void Dispose()
    {
        Stop();
        _apiHttp.Dispose();
    }
}
