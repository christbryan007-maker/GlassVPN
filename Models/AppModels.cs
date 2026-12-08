using System.Text.Json.Serialization;

namespace GlassVPN.Models;

public class AppSettings
{
    public string SubscriptionUrl { get; set; } = "";
    public string? SelectedNodeId { get; set; }
    public bool TunEnabled { get; set; } = false;
    public bool SystemProxyEnabled { get; set; } = true;
    public string RoutingMode { get; set; } = "global"; // "global" or "rule"
    public bool BypassTailscale { get; set; } = true;
    public int MixedPort { get; set; } = 10828;
    public int ClashApiPort { get; set; } = 10829;
    public string? QuotaRemaining { get; set; }
    public double? QuotaPercent { get; set; }
    public string? ExpiryDate { get; set; }
    public DateTime? LastUpdated { get; set; }
    public List<ServerNode> Nodes { get; set; } = new();
}

public class ServerNode
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Protocol { get; set; } = "ss"; // "ss" or "vmess"
    public string Server { get; set; } = "";
    public int Port { get; set; }
    public string Method { get; set; } = "aes-256-gcm";
    public string Password { get; set; } = "";
    public int AlterId { get; set; } = 0;
    public string Network { get; set; } = "tcp";
    public string Host { get; set; } = "";
    public string Path { get; set; } = "";
    public bool Tls { get; set; } = false;
    public string Sni { get; set; } = "";
    public string CountryCode { get; set; } = "UN";
    public string Flag { get; set; } = "🌐";
    public bool IsIepl { get; set; } = false;
    public string Multiplier { get; set; } = "";
    public int? LatencyMs { get; set; }
}

public class SafeNodeDto
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Protocol { get; set; } = "";
    public string CountryCode { get; set; } = "";
    public string Flag { get; set; } = "";
    public bool IsIepl { get; set; }
    public string Multiplier { get; set; } = "";
    public int? LatencyMs { get; set; }

    public static SafeNodeDto From(ServerNode n) => new()
    {
        Id = n.Id,
        Name = n.Name,
        Protocol = n.Protocol.ToUpperInvariant(),
        CountryCode = n.CountryCode,
        Flag = n.Flag,
        IsIepl = n.IsIepl,
        Multiplier = n.Multiplier,
        LatencyMs = n.LatencyMs
    };
}

public class UiStateDto
{
    public bool Connected { get; set; }
    public bool Connecting { get; set; }
    public bool IsAdmin { get; set; }
    public bool TunEnabled { get; set; }
    public bool SystemProxyEnabled { get; set; }
    public string RoutingMode { get; set; } = "global";
    public bool BypassTailscale { get; set; } = true;
    public string SubscriptionUrl { get; set; } = "";
    public string? SelectedNodeId { get; set; }
    public string? QuotaRemaining { get; set; }
    public double? QuotaPercent { get; set; }
    public string? ExpiryDate { get; set; }
    public string? LastUpdated { get; set; }
    public string? ErrorMessage { get; set; }
    public string? TailscaleStatus { get; set; }
    public long UpBytesPerSec { get; set; }
    public long DownBytesPerSec { get; set; }
    public long SessionSeconds { get; set; }
    public List<SafeNodeDto> Nodes { get; set; } = new();
    public List<string> RecentLogs { get; set; } = new();
}
