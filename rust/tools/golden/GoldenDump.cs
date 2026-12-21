// Golden fixture dumper.
//
// Loads the shipped 1.5.9 WPF assembly and calls the private
// `ApiService.GenerateSingBoxConfig` for each case, so the Rust builder can be
// diffed against the behaviour users actually had — not against a re-reading of
// the C# source.
//
// Build:  powershell -File tools\golden\dump.ps1
// Output: crates\core\tests\golden\*.json  (one file per case) and cases.json

using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Text;

internal static class GoldenDump
{
    private const string LegacyExe =
        @"E:\Python\292VPN\wpf\bin\Release\net48\292VPN.exe";

    private const string WireGuardConf =
        "[Interface]\n" +
        "PrivateKey = aGVsbG8td29ybGQtcHJpdmF0ZS1rZXktMDEyMzQ1Njc4OTA=\n" +
        "Address = 10.66.66.2/32\n" +
        "DNS = 1.1.1.1\n" +
        "\n" +
        "[Peer]\n" +
        "PublicKey = cHVibGljLWtleS1oZXJlLTAxMjM0NTY3ODkwYWJjZGVmZ2hpag==\n" +
        "AllowedIPs = 0.0.0.0/0\n" +
        "Endpoint = 103.190.37.169:51820\n" +
        "PersistentKeepalive = 25\n";

    private static Assembly _asm = null!;
    private static Type _api = null!;
    private static Type _proxy = null!;
    private static Type _config = null!;

    private static int Main(string[] args)
    {
        string outDir = args.Length > 0 ? args[0] : "crates/core/tests/golden";
        Directory.CreateDirectory(outDir);

        LoadLegacy();
        RedirectWireGuardDirectory(outDir);
        var cases = new List<string>();
        int written = 0;

        foreach (var spec in Cases())
        {
            object proxy = BuildProxy(spec.Type, spec.Ip, spec.Port, spec.User, spec.Pass);
            object config = BuildConfig(spec.Mode, spec.LocalPort, spec.UseVpnMode,
                                        spec.Procs, spec.TunName);
            string json = Invoke(proxy, config, spec.TunName);
            string path = Path.Combine(outDir, spec.Name + ".json");
            File.WriteAllText(path, json, new UTF8Encoding(false));
            cases.Add(spec.Name);
            written++;
            Console.WriteLine("[OK] " + spec.Name);
        }

        // Index file so the Rust test knows what to rebuild and how.
        var sb = new StringBuilder();
        sb.Append("{\n  \"cases\": [\n");
        for (int i = 0; i < Cases().Count; i++)
        {
            var spec = Cases()[i];
            sb.Append("    { \"name\": ").Append(Q(spec.Name));
            sb.Append(", \"type\": ").Append(Q(spec.Type));
            sb.Append(", \"ip\": ").Append(Q(spec.Ip));
            sb.Append(", \"port\": ").Append(spec.Port.ToString(CultureInfo.InvariantCulture));
            sb.Append(", \"user\": ").Append(Q(spec.User ?? ""));
            sb.Append(", \"pass\": ").Append(Q(spec.Pass ?? ""));
            sb.Append(", \"mode\": ").Append(Q(spec.Mode));
            sb.Append(", \"local_port\": ").Append(spec.LocalPort.ToString(CultureInfo.InvariantCulture));
            sb.Append(", \"use_vpn_mode\": ").Append(spec.UseVpnMode ? "true" : "false");
            sb.Append(", \"tun_name\": ").Append(Q(spec.TunName));
            sb.Append(", \"processes\": [");
            for (int j = 0; j < spec.Procs.Length; j++)
            {
                if (j > 0) sb.Append(", ");
                sb.Append(Q(spec.Procs[j]));
            }
            sb.Append("] }");
            sb.Append(i + 1 < Cases().Count ? ",\n" : "\n");
        }
        sb.Append("  ]\n}\n");
        File.WriteAllText(Path.Combine(outDir, "cases.json"), sb.ToString(),
                          new UTF8Encoding(false));

        Console.WriteLine($"\n{written} fixtures -> {Path.GetFullPath(outDir)}");
        return 0;
    }

    private static void LoadLegacy()
    {
        if (!File.Exists(LegacyExe))
        {
            throw new FileNotFoundException(
                "Khong thay ban 1.5.9 da build. Chay `dotnet build -c Release` trong wpf/ truoc.", LegacyExe);
        }
        _asm = Assembly.LoadFrom(LegacyExe);
        _api = _asm.GetType("_292VPN_WPF.ApiService", true)!;
        _proxy = _asm.GetType("_292VPN_WPF.Proxy", true)!;
        _config = _asm.GetType("_292VPN_WPF.ApiService+AppConfig", true)!;
    }

    /// WireGuard configs are read from `%ProgramData%\292VPN\WireGuard`, which
    /// needs elevation to write. Point the legacy static at a scratch directory
    /// and drop the fixture config there instead.
    private static void RedirectWireGuardDirectory(string outDir)
    {
        var paths = _asm.GetType("_292VPN_WPF.AppPaths", true)!;
        var dir = Path.Combine(Path.GetFullPath(outDir), ".wireguard");
        Directory.CreateDirectory(dir);

        SetReadOnlyStatic(paths, "WireGuardDirectory", dir);
        SetReadOnlyStatic(paths, "LegacyWireGuardConfigFile", Path.Combine(dir, "292vpn-client.conf"));

        File.WriteAllText(Path.Combine(dir, "292vpn-client.conf"), WireGuardConf, new UTF8Encoding(false));
    }

    private static void SetReadOnlyStatic(Type type, string property, string value)
    {
        var field = type.GetField("<" + property + ">k__BackingField",
            BindingFlags.NonPublic | BindingFlags.Static)
            ?? throw new InvalidOperationException("khong thay backing field cua " + property);
        field.SetValue(null, value);
        string actual = (string)type.GetProperty(property)!.GetValue(null)!;
        if (!string.Equals(actual, value, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                "khong doi duoc " + property + ": " + actual);
        }
    }

    private static string Invoke(object proxy, object config, string tunName)
    {
        // Bypass the constructor: it calls AppPaths.EnsureDirectoriesAndMigrateLegacyConfig
        // and would touch the user's %LOCALAPPDATA%.
        object service = System.Runtime.Serialization.FormatterServices
            .GetUninitializedObject(_api);

        var method = _api.GetMethod("GenerateSingBoxConfig",
            BindingFlags.NonPublic | BindingFlags.Instance)!;
        return (string)method.Invoke(service, new[] { proxy, config, tunName })!;
    }

    private static object BuildProxy(string type, string ip, int port, string? user, string? pass)
    {
        object proxy = Activator.CreateInstance(_proxy, true)!;
        Set(proxy, "Id", "p1");
        Set(proxy, "Name", "golden");
        Set(proxy, "Type", type);
        Set(proxy, "Ip", ip);
        Set(proxy, "Port", port);
        Set(proxy, "User", user ?? "");
        Set(proxy, "Pass", pass ?? "");
        return proxy;
    }

    private static object BuildConfig(string mode, int localPort, bool useVpnMode,
                                      string[] procs, string tunName)
    {
        object config = Activator.CreateInstance(_config, true)!;
        Set(config, "ProxyMode", mode);
        Set(config, "LocalPort", localPort);
        Set(config, "UseVpnMode", useVpnMode);
        Set(config, "AutoReconnect", true);
        Set(config, "ActiveProxyId", "p1");

        var list = (IList)Activator.CreateInstance(
            typeof(List<>).MakeGenericType(_asm.GetType("_292VPN_WPF.Proxy", true)!))!;
        Set(config, "SavedProxies", list);

        var allowed = new List<string>(procs);
        Set(config, "AllowedProcesses", allowed);
        return config;
    }

    private static void Set(object target, string property, object value)
    {
        var p = target.GetType().GetProperty(property,
            BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance);
        if (p == null) throw new InvalidOperationException("thieu property " + property);
        // AppConfig.AllowedProcesses is List<string>; reflection needs the exact type.
        if (p.PropertyType.IsInstanceOfType(value) || value == null)
        {
            p.SetValue(target, value);
            return;
        }
        p.SetValue(target, Convert.ChangeType(value, p.PropertyType, CultureInfo.InvariantCulture));
    }

    private sealed class Spec
    {
        public string Name = "";
        public string Type = "URL";
        public string Ip = "";
        public int Port;
        public string? User;
        public string? Pass;
        public string Mode = "all";
        public int LocalPort = 10809;
        public bool UseVpnMode = true;
        public string TunName = "292vpn-1234";
        public string[] Procs = Array.Empty<string>();
    }

    private static string Q(string value)
    {
        var sb = new StringBuilder("\"");
        foreach (char c in value)
        {
            switch (c)
            {
                case '"': sb.Append("\\\""); break;
                case '\\': sb.Append("\\\\"); break;
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                default:
                    if (c < 0x20) sb.Append("\\u").Append(((int)c).ToString("x4"));
                    else sb.Append(c);
                    break;
            }
        }
        return sb.Append('"').ToString();
    }

    private static List<Spec> Cases()
    {
        const string Vless =
            "vless://11111111-2222-3333-4444-555555555555@103.190.37.169:443" +
            "?encryption=none&security=tls&sni=cdn.example.com&type=ws" +
            "&host=cdn.example.com&path=%2Fws&fp=chrome#VN-Hanoi";

        const string Trojan =
            "trojan://secret-pass@103.190.37.170:443?sni=t.example.com&type=grpc" +
            "&serviceName=gun&security=tls#VN-Trojan";

        const string Hysteria2 =
            "hysteria2://pa55w0rd@103.190.37.171:8443?sni=h.example.com" +
            "&insecure=1&obfs=salamander&obfs-password=obfspass#VN-HY2";

        const string Shadowsocks =
            "ss://YWVzLTI1Ni1nY206c2VjcmV0@103.190.37.172:8388#VN-SS";

        var list = new List<Spec>();

        // --- URL profiles ---------------------------------------------------
        list.Add(new Spec { Name = "vless-all", Type = "URL", Ip = Vless });
        list.Add(new Spec { Name = "vless-selected", Type = "URL", Ip = Vless, Mode = "selected_only" });
        list.Add(new Spec { Name = "vless-bypass", Type = "URL", Ip = Vless, Mode = "bypass_selected" });
        list.Add(new Spec { Name = "trojan-all", Type = "URL", Ip = Trojan });
        list.Add(new Spec { Name = "hy2-all", Type = "URL", Ip = Hysteria2 });
        list.Add(new Spec { Name = "ss-all", Type = "URL", Ip = Shadowsocks });
        list.Add(new Spec { Name = "vless-proxy-only", Type = "URL", Ip = Vless, UseVpnMode = false });
        list.Add(new Spec { Name = "vless-port-20000", Type = "URL", Ip = Vless, LocalPort = 20000 });

        // --- split tunnelling ----------------------------------------------
        list.Add(new Spec
        {
            Name = "vless-selected-zalo",
            Type = "URL",
            Ip = Vless,
            Mode = "selected_only",
            Procs = new[] { @"C:\Program Files\Zalo\Zalo.exe" },
        });
        list.Add(new Spec
        {
            Name = "vless-selected-ultraviewer",
            Type = "URL",
            Ip = Vless,
            Mode = "selected_only",
            Procs = new[] { @"C:\Program Files\UltraViewer\UltraViewer_Desktop.exe" },
        });
        list.Add(new Spec
        {
            Name = "vless-selected-whatsapp",
            Type = "URL",
            Ip = Vless,
            Mode = "selected_only",
            Procs = new[] { @"C:\Program Files\WindowsApps\WhatsApp\WhatsApp.exe" },
        });
        list.Add(new Spec
        {
            Name = "vless-selected-multi",
            Type = "URL",
            Ip = Vless,
            Mode = "selected_only",
            Procs = new[]
            {
                @"C:\Program Files\Zalo\Zalo.exe",
                @"C:\Tools\chat.exe",
            },
        });
        list.Add(new Spec
        {
            Name = "vless-bypass-multi",
            Type = "URL",
            Ip = Vless,
            Mode = "bypass_selected",
            Procs = new[]
            {
                @"C:\Program Files\Zalo\Zalo.exe",
                @"C:\Tools\chat.exe",
            },
        });

        // --- classic type/ip/port proxies ----------------------------------
        list.Add(new Spec
        {
            Name = "socks5-all",
            Type = "SOCKS5",
            Ip = "10.20.30.40",
            Port = 1080,
            User = "user",
            Pass = "pass",
        });
        list.Add(new Spec
        {
            Name = "http-all",
            Type = "HTTP",
            Ip = "10.20.30.41",
            Port = 8080,
        });

        // --- WireGuard -------------------------------------------------------
        list.Add(new Spec
        {
            Name = "wireguard-all",
            Type = "WIREGUARD",
            Ip = WireGuardConf,
            Mode = "all",
        });
        list.Add(new Spec
        {
            Name = "wireguard-selected",
            Type = "WIREGUARD",
            Ip = WireGuardConf,
            Mode = "selected_only",
        });

        return list;
    }
}
