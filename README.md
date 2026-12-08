<p align="center">
  <img src="Assets/app.png" width="110" alt="GlassVPN Icon" />
</p>

# GlassVPN

A lightweight Windows 11 desktop VPN client with an **Apple Liquid Glass** UI, powered by [sing-box](https://github.com/SagerNet/sing-box) and built with **.NET 7 WPF + Windows WebView2**.

## Features

- **Apple Liquid Glass Design:** Native Windows 11 Acrylic translucency (`DWMWA_SYSTEMBACKDROP_TYPE`), rounded window corners, frosted specular glass cards with pointer-reactive highlights, and a floating 3-tab glass dock.
- **Built-in Tailscale Bypass:** Excludes `100.64.0.0/10` and `fd7a:115c:a1e0::/48` directly in `tun.route_exclude_address`, plus process/domain bypass rules for `tailscaled.exe`, `tailscale-ipn.exe`, `tailscale.exe`, `tailscale.com`, `tailscale.io`, and `ts.net` so TUN mode never slows down Tailscale direct P2P connections.
- **Subscription Support:** Parses Base64 `vmess://` and `ss://` subscription links, displays remaining traffic quota & expiry, supports instant zero-reconnect server switching via Clash API, region/IEPL filtering, and concurrent TCP ping tests.
- **One-Click TUN Elevation & System Tray:** Automatically prompts UAC when enabling TUN mode, or runs in lightweight Windows System Proxy mode without admin privileges.
- **Local & Private:** Zero telemetry, zero external web assets, and the local Clash API (`127.0.0.1:10829`) is protected with a random per-session Bearer secret.

## Prerequisites

- Windows 10/11 (x64) with WebView2 (pre-installed on Windows 11)
- [.NET 7 SDK](https://dotnet.microsoft.com/download/dotnet/7.0) (to build from source)
- [sing-box](https://github.com/SagerNet/sing-box/releases) (`v1.11+` for Windows amd64)

## Setup & Build

1. Download `sing-box.exe` (Windows amd64) and place it at:
   ```
   bin_core/sing-box.exe
   ```
   *(Optional, for Smart CN routing mode: place `geoip-cn.srs` and `geosite-cn.srs` inside `bin_core/srss/`.)*

2. Build and run:
   ```powershell
   dotnet build -c Release
   .\bin\Release\net7.0-windows\GlassVPN.exe
   ```

3. Or publish a self-contained single-file Windows executable:
   ```powershell
   dotnet publish -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -p:DebugType=none -p:DebugSymbols=false -o dist\GlassVPN
   ```

4. Open **Settings**, paste your subscription URL, click **Save & Refresh Subscription**, and tap **Connect**.
