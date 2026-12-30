using System.Globalization;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Internal.Configuration;

namespace SwitchBoard.Network.Mihomo.Importer;

internal sealed partial class LegacyConfiguration
{
    private List<T> ReadRows<T>(Fields root, string key, int limit, Func<Fields, T?> read) where T : class
    {
        var values = new List<T>();
        if (_error is not null || root.Sequence(key) is not { } items)
        {
            return values;
        }

        if (items.Count > limit)
        {
            _error = new CollectionCapExceededError(key, items.Count, limit);
            return values;
        }

        foreach (var item in items)
        {
            var fields = Open(item, key);
            if (read(fields) is not { } value || _error is not null)
            {
                fields.Reject();
                break;
            }

            values.Add(value);
        }

        return values;
    }

    private ExitSpec? Exit(Fields exit)
    {
        var name = Checked(ProxyName.Create(exit.Text("name")), exit, "name");
        var server = Checked(HostEndpoint.Create(exit.Text("server")), exit, "server");
        var port = Checked(ListenPort.Create(exit.Int("port") ?? 0), exit, "port");
        var udp = exit.Bool("udp") ?? true;
        var options = Options(exit, udp);
        if (name is null || server is null || port is null || options is null)
        {
            return null;
        }

        var key = options.Protocol switch
        {
            ExitProtocol.VMess or ExitProtocol.VLess or ExitProtocol.Tuic => "uuid",
            ExitProtocol.WireGuard => "private-key",
            _ => "password",
        };
        var credential = exit.Text(key);
        var preSharedKey = options.Protocol == ExitProtocol.WireGuard ? exit.Text("pre-shared-key") : null;
        if (!string.IsNullOrEmpty(credential))
        {
            _sensitiveValues.Add(credential);
        }

        if (!string.IsNullOrEmpty(preSharedKey))
        {
            _sensitiveValues.Add(preSharedKey);
        }

        // Reject empty secrets, pre-shared-key without private-key, or mismatched credential fields across protocols.
        if (credential is { Length: 0 }
            || preSharedKey is { Length: 0 }
            || (preSharedKey is not null && credential is null)
            || exit.Remaining.Keys.Any(k => k is "password" or "uuid" or "private-key" or "pre-shared-key"))
        {
            exit.Reject("credentials");
            return null;
        }

        SecretReference? secretRef = null;
        if (credential is not null)
        {
            var material = Checked(ExitSecretMaterial.Create(options.Protocol, credential, preSharedKey), exit, "credentials");
            if (material is null)
            {
                return null;
            }

            secretRef = Extract(ExitSecretEnvelopeCodec.Encode(material));
        }

        return Checked(ExitSpec.Create(EntityId.NewGuidV7(clock), name, options.Protocol, server, port, udp,
            excludeFromAutoProbe: false, options, secretRef), exit);
    }

    // SECURITY INVARIANT: INV-SECRETS-ISOLATED
    // Give each credential and subscription its own reference. Only the separate secret table holds the value.
    private SecretReference Extract(string secret)
    {
        var reference = SecretReference.New(clock);
        _secrets.Add(reference, secret);
        return reference;
    }

    private ExitProtocolOptions? Options(Fields exit, bool udp)
    {
        var type = exit.Text("type");
        switch (type)
        {
            case "ss":
                var plugin = exit.Text("plugin");
                var pluginOptions = exit.Section("plugin-opts");
                if (plugin is null && pluginOptions.Remaining.Count != 0)
                {
                    exit.Reject("plugin-opts");
                    return null;
                }

                return Checked(ShadowsocksExitOptions.Create(exit.Text("cipher"), udp, plugin,
                    pluginOptions.Text("mode"), pluginOptions.Text("host")), exit);

            case "trojan" or "vmess" or "vless":
                var network = exit.Text("network");
                var ws = exit.Section("ws-opts");
                var path = ws.Text("path");
                var host = ws.Section("headers").Text("Host");
                var grpc = exit.Section("grpc-opts").Text("grpc-service-name");
                var skip = exit.Bool("skip-cert-verify") ?? false;
                if (type == "trojan")
                {
                    return Checked(TrojanExitOptions.Create(exit.Text("sni"), exit.Strings("alpn"),
                        skip, udp, network, path, host, grpc), exit);
                }

                var tls = exit.Bool("tls") ?? true;
                var serverName = exit.Text("servername");
                if (type == "vmess")
                {
                    return Checked(VMessExitOptions.Create(exit.Text("cipher") ?? "auto", exit.Int("alterId") ?? 0,
                        tls, serverName, skip, udp, network, path, host, grpc), exit);
                }

                var reality = exit.Section("reality-opts");
                return Checked(VLessExitOptions.Create(exit.Text("flow"), tls, serverName, skip, udp,
                    network, path, host, grpc, exit.Text("client-fingerprint"),
                    reality.Text("public-key"), reality.Text("short-id")), exit);

            case "hysteria2":
                return Checked(Hysteria2ExitOptions.Create(exit.Text("sni"), exit.Strings("alpn"),
                    exit.Bool("skip-cert-verify") ?? false, exit.Text("obfs"), exit.Text("up"), exit.Text("down")), exit);

            case "wireguard":
                var keepalive = exit.Int("persistent-keepalive");
                return Checked(WireGuardExitOptions.Create(
                    exit.Text("ip"),
                    exit.Text("public-key"),
                    exit.Text("ipv6"),
                    exit.Int("mtu"),
                    exit.Values<byte>("reserved", static text =>
                        byte.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var value)
                            ? value : new InvalidValueError("Expected a byte.")),
                    udp,
                    keepalive is 0 ? null : keepalive,
                    exit.Bool("remote-dns-resolve") ?? false,
                    exit.Strings("dns"),
                    exit.Values("allowed-ips", NetworkCidr.Create)), exit);

            case "socks5":
                return Checked(Socks5ExitOptions.Create(exit.Text("username"), exit.Bool("tls") ?? false,
                    exit.Bool("skip-cert-verify") ?? false, udp), exit);

            case "http":
                return Checked(HttpExitOptions.Create(exit.Text("username"), exit.Bool("tls") ?? false,
                    exit.Bool("skip-cert-verify") ?? false, exit.Text("sni")), exit);

            case "tuic":
                return Checked(TuicExitOptions.Create(exit.Text("sni"), exit.Strings("alpn"),
                    exit.Bool("skip-cert-verify") ?? false, exit.Text("congestion-controller"),
                    exit.Text("udp-relay-mode"), exit.Bool("reduce-rtt") ?? false), exit);

            default:
                exit.Reject("type");
                return null;
        }
    }

    private sealed record Source(ProviderName Name, ProviderSourceKind Kind, SecretReference? Url,
        SafeRelativeFilePath? Path, int? Interval);

    private List<T> ReadProviders<T>(Fields root, string key, int limit, Func<Fields, Source, T?> read) where T : class
    {
        var providers = new List<T>();
        if (_error is not null || root.Take(key) is not { } node)
        {
            return providers;
        }

        if (node.Map is not { } map)
        {
            root.Reject(key, node.Line);
            return providers;
        }

        if (map.Count > limit)
        {
            _error = new CollectionCapExceededError(key, map.Count, limit);
            return providers;
        }

        foreach (var (label, entry) in map)
        {
            var fields = Open(entry, key);
            var name = Checked(ProviderName.Create(label), fields, "name");
            var source = name is null ? null : ReadSource(fields, name);
            if (source is null || read(fields, source) is not { } provider || _error is not null)
            {
                fields.Reject();
                break;
            }

            providers.Add(provider);
        }

        return providers;
    }

    private Source? ReadSource(Fields fields, ProviderName name)
    {
        var interval = fields.Int("interval");
        switch (fields.Text("type"))
        {
            case "http":
                var url = Checked(SafeHttpUrl.Create(fields.Text("url")), fields, "url");
                if (fields.Text("path") is not null)
                {
                    _warnings.Add($"Ignored remote provider cache path in {fields.Name}. SwitchBoard owns the cache.");
                }

                return url is null ? null : new(name, ProviderSourceKind.Remote, Extract(url.Value), null, interval);

            case "file":
                var path = Checked(SafeRelativeFilePath.Create(fields.Text("path")), fields, "path");
                return path is null ? null : new(name, ProviderSourceKind.LocalFile, null, path, interval);

            default:
                fields.Reject("type");
                return null;
        }
    }

    private ProxyProviderSpec? ProxyProvider(Fields fields, Source source)
    {
        var health = fields.Section("health-check");
        var url = health.Optional("url", SafeHttpUrl.Create);
        var enabled = health.Bool("enable") ?? (url is not null);
        var interval = health.Int("interval");
        var lazy = health.Bool("lazy") ?? true;
        if (enabled && url is null)
        {
            health.Reject("url");
        }

        if (!enabled && (url is not null || interval.HasValue))
        {
            _warnings.Add("Omitted disabled proxy provider health-check settings.");
        }

        return Checked(ProxyProviderSpec.Create(EntityId.NewGuidV7(clock), source.Name, source.Kind,
            remoteUrlSecretRef: source.Url, localFilePath: source.Path, refreshIntervalSeconds: source.Interval,
            healthCheckUrl: enabled ? url : null, healthCheckIntervalSeconds: enabled ? interval : null,
            healthCheckLazy: lazy), fields);
    }

    private RuleProviderSpec? RuleProvider(Fields fields, Source source)
    {
        var behavior = fields.Text("behavior") switch
        {
            "domain" => RuleSetBehavior.Domain,
            "ipcidr" => RuleSetBehavior.IpCidr,
            "classical" => RuleSetBehavior.Classical,
            _ => Invalid<RuleSetBehavior>(fields, "behavior"),
        };
        var format = fields.Text("format") switch
        {
            null or "yaml" => RuleSetFormat.Structured,
            "text" => RuleSetFormat.PlainText,
            _ => Invalid<RuleSetFormat>(fields, "format"),
        };
        return Checked(RuleProviderSpec.Create(EntityId.NewGuidV7(clock), source.Name, source.Kind, behavior, format,
            remoteUrlSecretRef: source.Url, localFilePath: source.Path, refreshIntervalSeconds: source.Interval), fields);
    }

    private List<ProxyGroupSpec> Groups(Fields root)
    {
        var values = new List<ProxyGroupSpec>();
        if (_error is not null || root.Sequence("proxy-groups") is not { } items)
        {
            return values;
        }

        if (items.Count > NetworkLimits.MaxProxyGroups)
        {
            _error = new CollectionCapExceededError("proxy-groups", items.Count, NetworkLimits.MaxProxyGroups);
            return values;
        }

        foreach (var item in items)
        {
            var fields = Open(item, "proxy-groups");
            var rawName = fields.Text("name");
            if (string.Equals(rawName?.Trim(), "GLOBAL", StringComparison.OrdinalIgnoreCase))
            {
                if (_sawLegacyGlobalGroup)
                {
                    fields.Reject("name");
                    break;
                }

                _sawLegacyGlobalGroup = true;
                ConsumeLegacyGlobalGroup(fields);
                if (_error is not null)
                {
                    break;
                }

                continue;
            }

            if (Group(fields, rawName) is not { } value || _error is not null)
            {
                fields.Reject();
                break;
            }

            values.Add(value);
        }

        return values;
    }

    private void ConsumeLegacyGlobalGroup(Fields fields)
    {
        _ = fields.Text("type") switch
        {
            "select" or "url-test" or "fallback" or "load-balance" => true,
            _ => Invalid<bool>(fields, "type"),
        };
        var proxies = fields.Values("proxies", ProxyName.Create);
        _ = fields.Values("use", ProviderName.Create);
        _ = fields.Optional("url", SafeHttpUrl.Create);
        _ = fields.Int("interval");
        _ = fields.Int("timeout");
        _ = fields.Bool("lazy");
        _ = fields.Text("strategy");
        if (_error is not null || proxies is null)
        {
            return;
        }

        _importedGlobalTarget = proxies.FirstOrDefault(static candidate => !candidate.IsReservedBuiltInName);
    }

    private ProxyGroupSpec? Group(Fields fields, string? rawName)
    {
        var name = Checked(GroupName.Create(rawName), fields, "name");
        var kind = fields.Text("type") switch
        {
            "select" => ProxyGroupKind.Select,
            "url-test" => ProxyGroupKind.UrlTest,
            "fallback" => ProxyGroupKind.Fallback,
            "load-balance" => ProxyGroupKind.LoadBalance,
            _ => Invalid<ProxyGroupKind>(fields, "type"),
        };
        return name is null ? null : Checked(ProxyGroupSpec.Create(EntityId.NewGuidV7(clock), name, kind,
            fields.Values("proxies", ProxyName.Create), fields.Values("use", ProviderName.Create),
            fields.Optional("url", SafeHttpUrl.Create), fields.Int("interval"), fields.Int("timeout"),
            fields.Bool("lazy") ?? true, fields.Text("strategy")), fields);
    }

    private List<RoutingRule> Rules(Fields root)
    {
        var rules = new List<RoutingRule>();
        if (_error is not null || root.Sequence("rules") is not { } nodes)
        {
            return rules;
        }

        if (nodes.Count > NetworkLimits.MaxRules)
        {
            _error = new CollectionCapExceededError("rules", nodes.Count, NetworkLimits.MaxRules);
            return rules;
        }

        foreach (var node in nodes)
        {
            if (node.Scalar is null || !LegacyRule.Parse(node.Scalar).TryGetValue(out var rule))
            {
                root.Reject("rules", node.Line);
                break;
            }

            rules.Add(rule);
        }

        return rules;
    }
}
