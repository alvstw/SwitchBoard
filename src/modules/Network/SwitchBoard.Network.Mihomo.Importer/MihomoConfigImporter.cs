using System.Globalization;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Internal.Configuration;

namespace SwitchBoard.Network.Mihomo.Importer;

/// <summary>Translates a single, untrusted legacy document. No file, engine or store access.</summary>
public sealed class MihomoConfigImporter : IEngineConfigImporter
{
    public Result<EngineConfigImportResult> Import(string rawEngineConfig, TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(clock);
        return LegacyYaml.Parse(rawEngineConfig).Bind(root => new LegacyConfiguration(clock).Translate(root));
    }
}

internal sealed partial class LegacyConfiguration(TimeProvider clock)
{
    private readonly Dictionary<SecretReference, string> _secrets = [];
    private readonly HashSet<string> _sensitiveValues = new(StringComparer.Ordinal);
    private readonly List<string> _stripped = [];
    private readonly List<string> _warnings = [];
    private readonly List<Fields> _sections = [];
    private ProxyName? _importedGlobalTarget;
    private bool _sawLegacyGlobalGroup;
    private Error? _error;

    public Result<EngineConfigImportResult> Translate(LegacyYamlNode document)
    {
        var root = new Fields(this, document, "configuration");
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string? controllerSecret = null;
        foreach (var key in root.Remaining.Keys)
        {
            var node = root.Remaining[key];
            if (!seen.Add(key))
            {
                return new InvalidValueError($"Duplicate top-level field at line {node.Line}.");
            }

            var canonical = key.ToLowerInvariant();
            switch (canonical)
            {
                case "tproxy-port" or "redir-port":
                    return new InvalidValueError($"Forbidden listener '{canonical}' at line {node.Line}.");
                case "external-controller" or "external-controller-unix" or "external-controller-tls"
                    or "external-controller-cors" or "external-controller-pipe" or "external-doh-server"
                    or "external-ui" or "external-ui-name" or "external-ui-url" or "secret"
                    or "geo-auto-update" or "geox-url" or "tun.dns-mode":
                    if (canonical == "secret")
                    {
                        controllerSecret = node.Scalar;
                    }

                    root.Take(key);
                    _stripped.Add(canonical);
                    break;
            }
        }

        var pendingBasic = ReadBasic(root);
        var profile = root.Section("profile");
        var settings = Checked(EngineProfileSettings.Create(
            profile.Bool("store-selected") ?? true, profile.Bool("store-fake-ip") ?? true), profile);
        var tunnel = Tunnel(root.Section("tun"));
        var dns = Dns(root.Section("dns"));
        var sniffer = Sniffer(root.Section("sniffer"));
        if (_error is not null || pendingBasic is null || settings is null || tunnel is null || dns is null || sniffer is null)
        {
            return _error ?? new InvalidValueError("Invalid engine settings.");
        }

        var trafficDefaults = TrafficSettings.CreateDefault();
        var traffic = TrafficSettings.Create(
            tunnel.Enable ? TrafficMode.Tun : TrafficMode.SystemProxy,
            tunnel.Enable ? GuardMode.GuardTunnel : GuardMode.Off,
            trafficDefaults.GuardFaultPolicy, trafficDefaults.GuardFaultReleaseTimeout,
            trafficDefaults.BlockIpv6WhenEngineIpv6Disabled);
        if (traffic.IsFailure)
        {
            return traffic.Error;
        }

        var exits = ReadRows(root, "proxies", NetworkLimits.MaxExits, Exit);
        var proxyProviders = ReadProviders(root, "proxy-providers", NetworkLimits.MaxProxyProviders, ProxyProvider);
        var ruleProviders = ReadProviders(root, "rule-providers", NetworkLimits.MaxRuleProviders, RuleProvider);
        var groups = Groups(root);
        var rules = Rules(root);
        if (_error is not null)
        {
            return _error;
        }

        var sensitive = new HashSet<string>(_secrets.Values, StringComparer.Ordinal);
        sensitive.UnionWith(_sensitiveValues);
        if (!string.IsNullOrEmpty(controllerSecret))
        {
            sensitive.Add(controllerSecret);
        }

        var globalTarget = ResolveImportedGlobalTarget(pendingBasic.Mode, exits, groups, sensitive);
        var basicResult = BasicEngineSettings.Create(
            pendingBasic.ProxyPort,
            pendingBasic.HttpPort,
            pendingBasic.SocksPort,
            pendingBasic.AllowLan,
            pendingBasic.BindAddress,
            pendingBasic.InterfaceName,
            pendingBasic.Mode,
            pendingBasic.Ipv6,
            pendingBasic.LogLevel,
            pendingBasic.UnifiedDelay,
            pendingBasic.TcpConcurrent,
            pendingBasic.KeepAliveIntervalSeconds,
            pendingBasic.GeodataMode,
            globalTarget);
        if (basicResult.IsFailure)
        {
            if (basicResult.Error is GlobalTargetRequiredError)
            {
                return basicResult.Error;
            }

            root.Reject("basic settings");
            return _error!;
        }

        var basic = basicResult.Value;

        // Each typed reader consumes its own fields. Never silently discard unsupported nested options.
        foreach (var section in _sections)
        {
            if (section.Remaining.Count > 0)
            {
                var (unsupportedKey, node) = section.Remaining.First();
                var keyLabel = unsupportedKey.Length <= 64 && !sensitive.Contains(unsupportedKey)
                    && unsupportedKey.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.')
                    ? $" '{unsupportedKey}'" : string.Empty;
                return new InvalidValueError(
                    $"Unsupported field{keyLabel} in {section.Name} at line {node.Line}.");
            }
        }

        foreach (var (key, node) in root.Remaining)
        {
            var label = key.Length <= 64 && !sensitive.Contains(key)
                && key.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.')
                ? $" '{key}'" : string.Empty;
            _warnings.Add($"Ignored unknown top-level field{label} at line {node.Line}.");
        }

        var result = NetworkConfiguration.Create(traffic.Value, basic, settings, tunnel, dns, sniffer,
            exits, proxyProviders, ruleProviders, groups, rules, clock);
        if (result.IsFailure)
        {
            // Reference errors can quote names, which may repeat credentials in a malformed document.
            return sensitive.Any(secret => result.Error.Message.Contains(secret, StringComparison.Ordinal))
                ? new InvalidValueError("Invalid network configuration. Sensitive details omitted.")
                : result.Error;
        }

        _warnings.AddRange(result.Value.Warnings);
        return new EngineConfigImportResult(result.Value, _secrets.AsReadOnly(), _stripped.AsReadOnly(), _warnings.AsReadOnly());
    }

    private sealed record PendingBasicSettings(
        ProxyPort ProxyPort,
        ListenPort? HttpPort,
        ListenPort? SocksPort,
        bool AllowLan,
        BindHost BindAddress,
        NetworkInterfaceName? InterfaceName,
        RoutingMode Mode,
        bool Ipv6,
        EngineLogLevel LogLevel,
        bool UnifiedDelay,
        bool TcpConcurrent,
        int KeepAliveIntervalSeconds,
        bool GeodataMode);

    private PendingBasicSettings? ReadBasic(Fields root)
    {
        var defaults = BasicEngineSettings.CreateDefault();
        var http = root.Int("port");
        var socks = root.Int("socks-port");
        var mixed = root.Int("mixed-port") ?? (http is null && socks is null ? defaults.ProxyPort.Value : 0);
        var proxyPort = Checked(ProxyPort.Create(mixed), root, "mixed-port");
        var bind = root.Optional("bind-address", BindHost.Create) ?? defaults.BindAddress;
        var mode = root.Text("mode") switch
        {
            null => defaults.Mode,
            "rule" => RoutingMode.Rule,
            "global" => RoutingMode.Global,
            "direct" => RoutingMode.Direct,
            _ => Invalid<RoutingMode>(root, "mode"),
        };
        var log = root.Text("log-level") switch
        {
            null => defaults.LogLevel,
            "silent" => EngineLogLevel.Silent,
            "error" => EngineLogLevel.Error,
            "warning" => EngineLogLevel.Warning,
            "info" => EngineLogLevel.Info,
            "debug" => EngineLogLevel.Debug,
            _ => Invalid<EngineLogLevel>(root, "log-level"),
        };
        if (proxyPort is null || _error is not null)
        {
            return null;
        }

        return new PendingBasicSettings(
            proxyPort,
            http is null or 0 ? null : Checked(ListenPort.Create(http.Value), root, "port"),
            socks is null or 0 ? null : Checked(ListenPort.Create(socks.Value), root, "socks-port"),
            root.Bool("allow-lan") ?? defaults.AllowLan,
            bind,
            root.Optional("interface-name", NetworkInterfaceName.Create),
            mode,
            root.Bool("ipv6") ?? defaults.Ipv6,
            log,
            root.Bool("unified-delay") ?? defaults.UnifiedDelay,
            root.Bool("tcp-concurrent") ?? defaults.TcpConcurrent,
            root.Int("keep-alive-interval") ?? defaults.KeepAliveIntervalSeconds,
            root.Bool("geodata-mode") ?? defaults.GeodataMode);
    }

    private ProxyName? ResolveImportedGlobalTarget(
        RoutingMode mode,
        IReadOnlyList<ExitSpec> exits,
        IReadOnlyList<ProxyGroupSpec> groups,
        HashSet<string> sensitive)
    {
        bool Exists(string name) =>
            groups.Any(g => string.Equals(g.Name.Value, name, StringComparison.Ordinal))
            || exits.Any(e => string.Equals(e.Name.Value, name, StringComparison.Ordinal));

        if (_importedGlobalTarget is { } candidate && !candidate.IsReservedBuiltInName && Exists(candidate.Value))
        {
            if (_sawLegacyGlobalGroup && !sensitive.Contains(candidate.Value))
            {
                _warnings.Add(
                    $"Normalized legacy 'GLOBAL' proxy group into basic.globalTarget ('{candidate.Value}'). SwitchBoard manages Global routing automatically.");
            }

            return candidate;
        }

        var danglingLegacyTarget = _sawLegacyGlobalGroup && _importedGlobalTarget is not null;
        if (danglingLegacyTarget)
        {
            _warnings.Add(
                "Omitted legacy 'GLOBAL' proxy group because its target did not match any imported proxy or proxy group.");
        }
        else if (_sawLegacyGlobalGroup && _importedGlobalTarget is null)
        {
            _warnings.Add(
                "Omitted legacy 'GLOBAL' proxy group because it declared no proxy or proxy group members.");
        }

        if (mode != RoutingMode.Global)
        {
            return null;
        }

        ProxyName? fallback = groups.Count > 0
            ? groups[0].Name.ToProxyName()
            : exits.Count > 0
                ? exits[0].Name
                : null;
        if (fallback is not null && !sensitive.Contains(fallback.Value))
        {
            _warnings.Add(danglingLegacyTarget
                ? $"Selected '{fallback.Value}' as basic.globalTarget instead. Review before applying."
                : $"Global routing mode had no explicit target; set basic.globalTarget to '{fallback.Value}'. Review before applying.");
        }

        return fallback;
    }

    private TunnelSettings? Tunnel(Fields tun)
    {
        if (tun.Take("dns-mode") is not null)
        {
            _stripped.Add("tun.dns-mode");
        }

        var defaults = TunnelSettings.CreateDefault();
        var stack = tun.Text("stack") switch
        {
            null => defaults.Stack,
            "system" => TunnelStack.System,
            "gvisor" => TunnelStack.Userspace,
            "mixed" => TunnelStack.Hybrid,
            _ => Invalid<TunnelStack>(tun, "stack"),
        };
        return Checked(TunnelSettings.Create(
            tun.Bool("enable") ?? false, stack,
            tun.Bool("auto-route") ?? defaults.AutoRoute,
            tun.Bool("auto-redirect") ?? defaults.AutoRedirect,
            tun.Bool("auto-detect-interface") ?? defaults.AutoDetectInterface,
            tun.Bool("strict-route") ?? defaults.StrictRoute,
            tun.Int("mtu") ?? defaults.Mtu, tun.Strings("dns-hijack"),
            tun.Values("route-address", NetworkCidr.Create),
            tun.Values("route-exclude-address", NetworkCidr.Create),
            tun.Bool("endpoint-independent-nat") ?? defaults.EndpointIndependentNat), tun);
    }

    private DnsSettings? Dns(Fields dns)
    {
        var defaults = DnsSettings.CreateDefault();
        var mode = dns.Text("enhanced-mode") switch
        {
            null => defaults.ResolutionMode,
            "fake-ip" => DnsResolutionMode.SyntheticIp,
            "redir-host" => DnsResolutionMode.MappedHost,
            _ => Invalid<DnsResolutionMode>(dns, "enhanced-mode"),
        };
        var filter = dns.Section("fallback-filter");
        var fallback = Checked(DnsFallbackFilterSettings.Create(
            filter.Bool("geoip") ?? false, filter.Text("geoip-code") ?? "CN", filter.Strings("geosite"),
            filter.Values("ipcidr", NetworkCidr.Create), filter.Strings("domain")), filter);
        var patterns = dns.Strings("fake-ip-filter");
        // SECURITY INVARIANT: INV-DNS-LOOPBACK
        // Reject a non-loopback listener. The domain merges mandatory bypasses into every explicit list.
        var settings = Checked(DnsSettings.Create(
            dns.Bool("enable") ?? defaults.Enable,
            dns.Optional("listen", LoopbackListenEndpoint.Create) ?? defaults.Listen,
            dns.Bool("ipv6") ?? defaults.Ipv6, mode,
            dns.Optional("fake-ip-range", SyntheticIpPool.Create) ?? defaults.SyntheticIpPool,
            patterns, dns.Strings("default-nameserver"), dns.Strings("proxy-server-nameserver"),
            dns.Strings("nameserver"), dns.Strings("fallback"), fallback), dns);
        if (patterns is not null && settings is not null && settings.SyntheticIpBypassPatterns.Count > patterns.Count)
        {
            _warnings.Add("Added missing loopback bypasses to dns.fake-ip-filter to preserve localhost and *.localhost.");
        }

        return settings;
    }

    private SnifferSettings? Sniffer(Fields sniffer)
    {
        var defaults = SnifferSettings.CreateDefault();
        Dictionary<SniffProtocol, ProtocolSniffRule>? protocols = null;
        if (sniffer.Take("sniff") is { } node)
        {
            protocols = [];
            var sniff = Open(node, "sniffer.sniff");
            foreach (var (key, protocol) in new[] { ("HTTP", SniffProtocol.Http), ("TLS", SniffProtocol.Tls), ("QUIC", SniffProtocol.Quic) })
            {
                if (sniff.Take(key) is { } entry)
                {
                    var options = Open(entry, key);
                    var rule = Checked(ProtocolSniffRule.Create(
                        options.Strings("ports"), options.Bool("override-destination")), options);
                    if (rule is not null)
                    {
                        protocols.Add(protocol, rule);
                    }
                }
            }
        }

        return Checked(SnifferSettings.Create(
            sniffer.Bool("enable") ?? defaults.Enable,
            sniffer.Bool("force-dns-mapping") ?? defaults.ForceDnsMapping,
            sniffer.Bool("parse-pure-ip") ?? defaults.ParsePureIp,
            sniffer.Bool("override-destination") ?? defaults.OverrideDestination,
            protocols, sniffer.Strings("skip-domain"), sniffer.Strings("force-domain")), sniffer);
    }

    private Fields Open(LegacyYamlNode? node, string name)
    {
        var fields = new Fields(this, node, name);
        if (node is not null)
        {
            _sections.Add(fields);
        }

        return fields;
    }

    private T Invalid<T>(Fields fields, string key) where T : struct
    {
        fields.Reject(key);
        return default;
    }

    private T? Checked<T>(Result<T> result, Fields fields, string? key = null) where T : class
    {
        if (result.TryGetValue(out var value))
        {
            return value;
        }

        // Domain diagnostics may quote untrusted scalar values. Report only known field names.
        fields.Reject(key);
        return null;
    }

    /// <summary>
    /// A missing optional field may use its default. A malformed field records a permanent failure for
    /// this import, so no fallback or partial list can reach the aggregate on a failed read.
    /// </summary>
    private sealed class Fields
    {
        private readonly LegacyConfiguration _owner;
        private readonly int _line;
        private string? _lastKey;
        private int _lastLine;

        public string Name { get; }
        public Dictionary<string, LegacyYamlNode> Remaining { get; }

        public Fields(LegacyConfiguration owner, LegacyYamlNode? node, string name)
        {
            _owner = owner;
            _line = node?.Line ?? 1;
            Name = name;
            Remaining = node?.Map ?? [];
            if (node is { Map: null })
            {
                Reject();
            }
        }

        public void Reject(string? key = null, int? line = null)
        {
            var field = key is null ? Name : $"{Name}.{key}";
            var location = line ?? (key is not null && key == _lastKey ? _lastLine : _line);
            _owner._error ??= new InvalidValueError($"Invalid or unsupported {field} at line {location}.");
        }

        public LegacyYamlNode? Take(string key)
        {
            if (!Remaining.Remove(key, out var node))
            {
                return null;
            }

            _lastKey = key;
            _lastLine = node.Line;
            return node;
        }

        public Fields Section(string key) => _owner.Open(Take(key), key);

        public string? Text(string key)
        {
            var node = Take(key);
            if (node is { Scalar: null })
            {
                Reject(key, node.Line);
            }

            return node?.Scalar;
        }

        public T? Optional<T>(string key, Func<string, Result<T>> factory) where T : class =>
            Text(key) is { } value ? _owner.Checked(factory(value), this, key) : null;

        public int? Int(string key)
        {
            if (Text(key) is not { } text)
            {
                return null;
            }

            if (int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var number))
            {
                return number;
            }

            Reject(key);
            return null;
        }

        public bool? Bool(string key)
        {
            var text = Text(key);
            if (text is null)
            {
                return null;
            }

            if (text.Equals("true", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (text.Equals("false", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            Reject(key);
            return null;
        }

        public List<LegacyYamlNode>? Sequence(string key)
        {
            var node = Take(key);
            if (node is { Items: null })
            {
                Reject(key, node.Line);
            }

            return node?.Items;
        }

        public List<string>? Strings(string key) => Values(key, Result.Success);

        public List<T>? Values<T>(string key, Func<string, Result<T>> factory)
        {
            if (Sequence(key) is not { } items)
            {
                return null;
            }

            var values = new List<T>(items.Count);
            foreach (var item in items)
            {
                if (item.Scalar is null || !factory(item.Scalar).TryGetValue(out var value))
                {
                    Reject(key, item.Line);
                    return null;
                }

                values.Add(value);
            }

            return values;
        }
    }
}
