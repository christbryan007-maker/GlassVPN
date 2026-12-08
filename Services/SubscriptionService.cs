using System.Diagnostics;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using GlassVPN.Models;

namespace GlassVPN.Services;

public record SubscriptionFetchResult(
    List<ServerNode> Nodes,
    string? QuotaRemaining,
    double? QuotaPercent,
    string? ExpiryDate
);

public class SubscriptionService
{
    private static readonly HttpClient Http = new()
    {
        Timeout = TimeSpan.FromSeconds(15)
    };

    static SubscriptionService()
    {
        Http.DefaultRequestHeaders.UserAgent.ParseAdd("v2rayN/7.10.5");
    }

    public async Task<SubscriptionFetchResult> FetchAsync(string url, CancellationToken ct = default)
    {
        var raw = (await Http.GetStringAsync(url, ct)).Trim();
        var decoded = TryBase64Decode(raw) ?? raw;
        var lines = decoded.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);

        var nodes = new List<ServerNode>();
        string? quotaRemaining = null;
        double? quotaPercent = null;
        string? expiryDate = null;
        int idx = 1;

        foreach (var rawLine in lines)
        {
            var line = rawLine.Trim();
            if (string.IsNullOrEmpty(line)) continue;

            ServerNode? node = null;
            if (line.StartsWith("vmess://", StringComparison.OrdinalIgnoreCase))
            {
                node = ParseVmess(line, idx);
            }
            else if (line.StartsWith("ss://", StringComparison.OrdinalIgnoreCase))
            {
                node = ParseShadowsocks(line, idx);
            }

            if (node == null) continue;

            // Extract iKuuu metadata info rows instead of polluting the node list
            if (node.Name.Contains("剩余流量") || node.Server.Equals("www.g00gle.com", StringComparison.OrdinalIgnoreCase))
            {
                var pctMatch = Regex.Match(node.Name, @"([\d.]+)\s*%");
                if (pctMatch.Success && double.TryParse(pctMatch.Groups[1].Value, System.Globalization.NumberStyles.Any, System.Globalization.CultureInfo.InvariantCulture, out var pct))
                {
                    quotaPercent = pct;
                }
                var gbMatch = Regex.Match(node.Name, @"([\d.]+\s*[KMGT]?B)", RegexOptions.IgnoreCase);
                if (gbMatch.Success)
                {
                    quotaRemaining = gbMatch.Groups[1].Value.ToUpperInvariant();
                }
                var expMatch = Regex.Match(node.Name, @"(\d{4}-\d{2}-\d{2})");
                if (expMatch.Success)
                {
                    expiryDate = expMatch.Groups[1].Value;
                }
                continue;
            }

            if (node.Name.Contains("过期时间"))
            {
                var expMatch = Regex.Match(node.Name, @"(\d{4}-\d{2}-\d{2})");
                if (expMatch.Success) expiryDate = expMatch.Groups[1].Value;
                continue;
            }

            EnrichMetadata(node);
            nodes.Add(node);
            idx++;
        }

        return new SubscriptionFetchResult(nodes, quotaRemaining, quotaPercent, expiryDate);
    }

    private static ServerNode? ParseVmess(string line, int idx)
    {
        try
        {
            var b64 = line["vmess://".Length..].Trim();
            var json = TryBase64Decode(b64);
            if (string.IsNullOrWhiteSpace(json)) return null;

            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;

            string GetStr(string prop, string def = "")
            {
                if (!root.TryGetProperty(prop, out var el)) return def;
                return el.ValueKind switch
                {
                    JsonValueKind.String => el.GetString() ?? def,
                    JsonValueKind.Number => el.GetRawText(),
                    _ => def
                };
            }

            int GetInt(string prop, int def = 0)
            {
                var s = GetStr(prop);
                return int.TryParse(s, out var v) ? v : def;
            }

            var server = GetStr("add");
            var port = GetInt("port");
            if (string.IsNullOrWhiteSpace(server) || port <= 0) return null;

            var tlsStr = GetStr("tls");
            var scy = GetStr("scy", "auto");
            if (string.IsNullOrWhiteSpace(scy)) scy = "auto";

            return new ServerNode
            {
                Id = $"node-{idx}",
                Name = GetStr("ps", $"{server}:{port}"),
                Protocol = "vmess",
                Server = server,
                Port = port,
                Password = GetStr("id"),
                AlterId = GetInt("aid"),
                Method = scy,
                Network = string.IsNullOrWhiteSpace(GetStr("net")) ? "tcp" : GetStr("net").ToLowerInvariant(),
                Host = GetStr("host"),
                Path = GetStr("path"),
                Tls = tlsStr.Equals("tls", StringComparison.OrdinalIgnoreCase),
                Sni = GetStr("sni")
            };
        }
        catch
        {
            return null;
        }
    }

    private static ServerNode? ParseShadowsocks(string line, int idx)
    {
        try
        {
            var body = line["ss://".Length..].Trim();
            var remark = "";
            var hashIdx = body.IndexOf('#');
            if (hashIdx >= 0)
            {
                remark = Uri.UnescapeDataString(body[(hashIdx + 1)..]);
                body = body[..hashIdx];
            }

            var qIdx = body.IndexOf('?');
            if (qIdx >= 0) body = body[..qIdx];

            string method, password, host;
            int port;

            if (body.Contains('@'))
            {
                var atIdx = body.LastIndexOf('@');
                var userInfo = body[..atIdx];
                var hostPort = body[(atIdx + 1)..];
                var decUser = TryBase64Decode(userInfo) ?? Uri.UnescapeDataString(userInfo);
                var colonIdx = decUser.IndexOf(':');
                if (colonIdx <= 0) return null;
                method = decUser[..colonIdx];
                password = decUser[(colonIdx + 1)..];

                var portColon = hostPort.LastIndexOf(':');
                if (portColon <= 0) return null;
                host = hostPort[..portColon].Trim('[', ']');
                if (!int.TryParse(hostPort[(portColon + 1)..], out port)) return null;
            }
            else
            {
                var dec = TryBase64Decode(body);
                if (string.IsNullOrWhiteSpace(dec)) return null;
                var atIdx = dec.LastIndexOf('@');
                if (atIdx <= 0) return null;
                var creds = dec[..atIdx];
                var hostPort = dec[(atIdx + 1)..];
                var colonIdx = creds.IndexOf(':');
                if (colonIdx <= 0) return null;
                method = creds[..colonIdx];
                password = creds[(colonIdx + 1)..];

                var portColon = hostPort.LastIndexOf(':');
                if (portColon <= 0) return null;
                host = hostPort[..portColon].Trim('[', ']');
                if (!int.TryParse(hostPort[(portColon + 1)..], out port)) return null;
            }

            return new ServerNode
            {
                Id = $"node-{idx}",
                Name = string.IsNullOrWhiteSpace(remark) ? $"{host}:{port}" : remark,
                Protocol = "ss",
                Server = host,
                Port = port,
                Method = method,
                Password = password
            };
        }
        catch
        {
            return null;
        }
    }

    private static void EnrichMetadata(ServerNode n)
    {
        var name = n.Name;
        n.IsIepl = name.Contains("IEPL", StringComparison.OrdinalIgnoreCase);

        var multMatch = Regex.Match(name, @"(x\d+(?:\.\d+)?)", RegexOptions.IgnoreCase);
        if (multMatch.Success) n.Multiplier = multMatch.Groups[1].Value;

        var regions = new (string Keyword, string Code, string Flag)[]
        {
            ("香港", "HK", "🇭🇰"), ("HK", "HK", "🇭🇰"),
            ("日本", "JP", "🇯🇵"), ("JP", "JP", "🇯🇵"),
            ("新加坡", "SG", "🇸🇬"), ("SG", "SG", "🇸🇬"),
            ("台湾", "TW", "🇹🇼"), ("TW", "TW", "🇹🇼"),
            ("美国", "US", "🇺🇸"), ("US", "US", "🇺🇸"),
            ("英国", "GB", "🇬🇧"), ("UK", "GB", "🇬🇧"),
            ("韩国", "KR", "🇰🇷"), ("KR", "KR", "🇰🇷"),
            ("德国", "DE", "🇩🇪"), ("DE", "DE", "🇩🇪"),
            ("法国", "FR", "🇫🇷"), ("FR", "FR", "🇫🇷"),
            ("加拿大", "CA", "🇨🇦"), ("CA", "CA", "🇨🇦"),
            ("澳大利亚", "AU", "🇦🇺"), ("AU", "AU", "🇦🇺"),
            ("俄罗斯", "RU", "🇷🇺"), ("RU", "RU", "🇷🇺"),
            ("土耳其", "TR", "🇹🇷"), ("TR", "TR", "🇹🇷"),
            ("阿根廷", "AR", "🇦🇷"), ("AR", "AR", "🇦🇷"),
            ("印度", "IN", "🇮🇳"), ("IN", "IN", "🇮🇳"),
            ("乌克兰", "UA", "🇺🇦"), ("UA", "UA", "🇺🇦"),
        };

        foreach (var (kw, code, flag) in regions)
        {
            if (name.Contains(kw, StringComparison.OrdinalIgnoreCase))
            {
                n.CountryCode = code;
                n.Flag = flag;
                return;
            }
        }
    }

    public static async Task<int> PingTcpAsync(ServerNode node, CancellationToken ct = default)
    {
        try
        {
            using var tcp = new TcpClient();
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(2500);
            var sw = Stopwatch.StartNew();
            await tcp.ConnectAsync(node.Server, node.Port, timeoutCts.Token);
            sw.Stop();
            return (int)Math.Max(1, sw.ElapsedMilliseconds);
        }
        catch
        {
            return -1;
        }
    }

    private static string? TryBase64Decode(string input)
    {
        try
        {
            var s = input.Replace('-', '+').Replace('_', '/').Replace("\r", "").Replace("\n", "").Trim();
            int mod = s.Length % 4;
            if (mod > 0) s += new string('=', 4 - mod);
            var bytes = Convert.FromBase64String(s);
            return Encoding.UTF8.GetString(bytes);
        }
        catch
        {
            return null;
        }
    }
}
