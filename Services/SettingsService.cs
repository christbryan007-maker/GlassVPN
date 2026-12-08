using System.IO;
using System.Text.Json;
using GlassVPN.Models;

namespace GlassVPN.Services;

public class SettingsService
{
    public string ProjectRoot { get; }
    public string DataDir { get; }
    public string CoreDir { get; }
    public string SettingsPath { get; }

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true
    };

    public SettingsService()
    {
        ProjectRoot = ResolveProjectRoot();
        DataDir = Path.Combine(ProjectRoot, "data");
        CoreDir = Path.Combine(ProjectRoot, "bin_core");
        Directory.CreateDirectory(DataDir);
        SettingsPath = Path.Combine(DataDir, "settings.json");
    }

    private static string ResolveProjectRoot()
    {
        // Support running both from bin\Debug\net7.0-windows\ and published folder
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (int i = 0; i < 6 && dir != null; i++)
        {
            if (Directory.Exists(Path.Combine(dir.FullName, "bin_core")))
                return dir.FullName;
            dir = dir.Parent;
        }
        return AppContext.BaseDirectory;
    }

    public AppSettings Load()
    {
        try
        {
            if (File.Exists(SettingsPath))
            {
                var json = File.ReadAllText(SettingsPath);
                var loaded = JsonSerializer.Deserialize<AppSettings>(json, JsonOpts);
                if (loaded != null) return loaded;
            }
        }
        catch { }
        return new AppSettings();
    }

    public void Save(AppSettings settings)
    {
        var json = JsonSerializer.Serialize(settings, JsonOpts);
        File.WriteAllText(SettingsPath, json);
    }
}
