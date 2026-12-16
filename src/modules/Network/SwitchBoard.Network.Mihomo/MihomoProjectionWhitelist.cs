using System.Collections.Frozen;
using SwitchBoard.Network.Contracts.Configuration;

namespace SwitchBoard.Network.Mihomo;

/// <summary>
/// Single authoritative closed projection whitelist and forbidden-key table for <c>mihomo v1.19.35</c> on macOS.
/// Shared 1:1 by <see cref="MihomoConfigCompiler"/> and <see cref="MihomoConfigVerifier"/>.
/// </summary>
// SECURITY INVARIANT: INV-ROOT-CLOSED-CONFIG & INV-NO-PRIV-DOWNLOADS
// Every projected key is exact-case whitelisted per schema and per exit protocol; private-key is permitted
// exclusively on WireGuard exits (never on TLS/proxy protocols where mihomo treats it as a local file path).
public static class MihomoProjectionWhitelist
{
    public enum ValueKind
    {
        Scalar,
        Mapping,
        SequenceOfScalars,
        SequenceOfMappings,
    }

    public enum SchemaId
    {
        Root,
        Profile,
        Tun,
        Dns,
        DnsFallbackFilter,
        Sniffer,
        SnifferSniff,
        SnifferProtocolEntry,
        ProxyItem,
        PluginOpts,
        WsOpts,
        WsHeaders,
        GrpcOpts,
        RealityOpts,
        ProxyProvidersMap,
        ProxyProviderEntry,
        ProxyProviderHealthCheck,
        ProxyGroupItem,
        RuleProvidersMap,
        RuleProviderEntry,
        ProxyProviderFile,
        RuleProviderFile,
    }

    public readonly record struct FieldSpec(ValueKind Kind, SchemaId ChildSchema);

    /// <summary>
    /// Keys forbidden at any mapping scope across the projected <c>mihomo v1.19.35</c> configuration
    /// (controllers, UI, secrets, extra inbound servers, privileged downloads, root cert file reads,
    /// clock/firewall mutations, non-macOS kernel features, and macOS kernel hazards such as <c>sendmsgx</c>).
    /// </summary>
    public static IReadOnlyList<string> ForbiddenKeys { get; } =
    [
        "external-controller",
        "external-controller-tls",
        "external-controller-unix",
        "external-controller-pipe",
        "external-controller-cors",
        "external-controller-routing-mark",
        "external-doh-server",
        "external-ui",
        "external-ui-name",
        "external-ui-url",
        "secret",
        "tproxy-port",
        "redir-port",
        "ss-config",
        "vmess-config",
        "listeners",
        "tunnels",
        "tuic-server",
        "geox-url",
        "geo-update-interval",
        "age-secret-key",
        "certificate",
        "client-auth-cert",
        "ech-key",
        "custom-certifactes",
        "custom-certificates",
        "ntp",
        "iptables",
        "clash-for-android",
        "routing-mark",
        "listen-routing-mark",
        "file-descriptor",
        "auto-redirect",
        "auto-redirect-input-mark",
        "auto-redirect-output-mark",
        "iproute2-table-index",
        "iproute2-rule-index",
        "gso",
        "gso-max-size",
        "include-android-user",
        "include-package",
        "exclude-package",
        "route-address-set",
        "route-exclude-address-set",
        "sendmsgx",
        "inet4-route-address",
        "inet6-route-address",
        "inet4-route-exclude-address",
        "inet6-route-exclude-address",
    ];

    /// <summary>
    /// Top-level-only forbidden keys (e.g. top-level <c>tls</c>, which reads local PEM paths as root,
    /// whereas per-proxy <c>tls</c> is a boolean flag on selected protocols).
    /// </summary>
    public static IReadOnlyList<string> ForbiddenTopLevelKeys { get; } =
    [
        "tls",
    ];

    internal static readonly FrozenSet<string> ForbiddenKeySet =
        FrozenSet.ToFrozenSet(ForbiddenKeys, StringComparer.OrdinalIgnoreCase);

    internal static readonly FrozenSet<string> ForbiddenTopLevelKeySet =
        FrozenSet.ToFrozenSet(ForbiddenTopLevelKeys, StringComparer.OrdinalIgnoreCase);

    public static FrozenDictionary<string, FieldSpec> RootSchema { get; } = CreateSchema(
    [
        ("mixed-port", ValueKind.Scalar, SchemaId.Root),
        ("port", ValueKind.Scalar, SchemaId.Root),
        ("socks-port", ValueKind.Scalar, SchemaId.Root),
        ("allow-lan", ValueKind.Scalar, SchemaId.Root),
        ("bind-address", ValueKind.Scalar, SchemaId.Root),
        ("interface-name", ValueKind.Scalar, SchemaId.Root),
        ("mode", ValueKind.Scalar, SchemaId.Root),
        ("ipv6", ValueKind.Scalar, SchemaId.Root),
        ("log-level", ValueKind.Scalar, SchemaId.Root),
        ("unified-delay", ValueKind.Scalar, SchemaId.Root),
        ("tcp-concurrent", ValueKind.Scalar, SchemaId.Root),
        ("keep-alive-interval", ValueKind.Scalar, SchemaId.Root),
        ("geodata-mode", ValueKind.Scalar, SchemaId.Root),
        ("geo-auto-update", ValueKind.Scalar, SchemaId.Root),
        ("profile", ValueKind.Mapping, SchemaId.Profile),
        ("tun", ValueKind.Mapping, SchemaId.Tun),
        ("dns", ValueKind.Mapping, SchemaId.Dns),
        ("sniffer", ValueKind.Mapping, SchemaId.Sniffer),
        ("proxies", ValueKind.SequenceOfMappings, SchemaId.ProxyItem),
        ("proxy-providers", ValueKind.Mapping, SchemaId.ProxyProvidersMap),
        ("proxy-groups", ValueKind.SequenceOfMappings, SchemaId.ProxyGroupItem),
        ("rule-providers", ValueKind.Mapping, SchemaId.RuleProvidersMap),
        ("rules", ValueKind.SequenceOfScalars, SchemaId.Root),
    ]);

    public static FrozenDictionary<string, FieldSpec> ProfileSchema { get; } = CreateSchema(
    [
        ("store-selected", ValueKind.Scalar, SchemaId.Root),
        ("store-fake-ip", ValueKind.Scalar, SchemaId.Root),
    ]);

    public static FrozenDictionary<string, FieldSpec> TunSchema { get; } = CreateSchema(
    [
        ("enable", ValueKind.Scalar, SchemaId.Root),
        ("stack", ValueKind.Scalar, SchemaId.Root),
        ("auto-route", ValueKind.Scalar, SchemaId.Root),
        ("auto-detect-interface", ValueKind.Scalar, SchemaId.Root),
        ("strict-route", ValueKind.Scalar, SchemaId.Root),
        ("mtu", ValueKind.Scalar, SchemaId.Root),
        ("endpoint-independent-nat", ValueKind.Scalar, SchemaId.Root),
        ("dns-mode", ValueKind.Scalar, SchemaId.Root),
        ("dns-hijack", ValueKind.SequenceOfScalars, SchemaId.Root),
        ("route-address", ValueKind.SequenceOfScalars, SchemaId.Root),
        ("route-exclude-address", ValueKind.SequenceOfScalars, SchemaId.Root),
    ]);

    public static FrozenDictionary<string, FieldSpec> DnsSchema { get; } = CreateSchema(
    [
        ("enable", ValueKind.Scalar, SchemaId.Root),
        ("ipv6", ValueKind.Scalar, SchemaId.Root),
        ("listen", ValueKind.Scalar, SchemaId.Root),
        ("enhanced-mode", ValueKind.Scalar, SchemaId.Root),
        ("fake-ip-range", ValueKind.Scalar, SchemaId.Root),
        ("fake-ip-filter", ValueKind.SequenceOfScalars, SchemaId.Root),
        ("default-nameserver", ValueKind.SequenceOfScalars, SchemaId.Root),
        ("proxy-server-nameserver", ValueKind.SequenceOfScalars, SchemaId.Root),
        ("nameserver", ValueKind.SequenceOfScalars, SchemaId.Root),
        ("fallback", ValueKind.SequenceOfScalars, SchemaId.Root),
        ("fallback-filter", ValueKind.Mapping, SchemaId.DnsFallbackFilter),
    ]);

    public static FrozenDictionary<string, FieldSpec> DnsFallbackFilterSchema { get; } = CreateSchema(
    [
        ("geoip", ValueKind.Scalar, SchemaId.Root),
        ("geoip-code", ValueKind.Scalar, SchemaId.Root),
        ("geosite", ValueKind.SequenceOfScalars, SchemaId.Root),
        ("ipcidr", ValueKind.SequenceOfScalars, SchemaId.Root),
        ("domain", ValueKind.SequenceOfScalars, SchemaId.Root),
    ]);

    public static FrozenDictionary<string, FieldSpec> SnifferSchema { get; } = CreateSchema(
    [
        ("enable", ValueKind.Scalar, SchemaId.Root),
        ("force-dns-mapping", ValueKind.Scalar, SchemaId.Root),
        ("parse-pure-ip", ValueKind.Scalar, SchemaId.Root),
        ("override-destination", ValueKind.Scalar, SchemaId.Root),
        ("sniff", ValueKind.Mapping, SchemaId.SnifferSniff),
        ("skip-domain", ValueKind.SequenceOfScalars, SchemaId.Root),
        ("force-domain", ValueKind.SequenceOfScalars, SchemaId.Root),
    ]);

    public static FrozenDictionary<string, FieldSpec> SnifferSniffSchema { get; } = CreateSchema(
    [
        ("HTTP", ValueKind.Mapping, SchemaId.SnifferProtocolEntry),
        ("TLS", ValueKind.Mapping, SchemaId.SnifferProtocolEntry),
        ("QUIC", ValueKind.Mapping, SchemaId.SnifferProtocolEntry),
    ]);

    public static FrozenDictionary<string, FieldSpec> SnifferProtocolEntrySchema { get; } = CreateSchema(
    [
        ("ports", ValueKind.SequenceOfScalars, SchemaId.Root),
        ("override-destination", ValueKind.Scalar, SchemaId.Root),
    ]);

    public static FrozenDictionary<string, FieldSpec> ProxyItemSchema { get; } = CreateSchema(
    [
        ("name", ValueKind.Scalar, SchemaId.Root),
        ("type", ValueKind.Scalar, SchemaId.Root),
        ("server", ValueKind.Scalar, SchemaId.Root),
        ("port", ValueKind.Scalar, SchemaId.Root),
        ("password", ValueKind.Scalar, SchemaId.Root),
        ("uuid", ValueKind.Scalar, SchemaId.Root),
        ("private-key", ValueKind.Scalar, SchemaId.Root),
        ("pre-shared-key", ValueKind.Scalar, SchemaId.Root),
        ("cipher", ValueKind.Scalar, SchemaId.Root),
        ("alterId", ValueKind.Scalar, SchemaId.Root),
        ("udp", ValueKind.Scalar, SchemaId.Root),
        ("plugin", ValueKind.Scalar, SchemaId.Root),
        ("plugin-opts", ValueKind.Mapping, SchemaId.PluginOpts),
        ("sni", ValueKind.Scalar, SchemaId.Root),
        ("servername", ValueKind.Scalar, SchemaId.Root),
        ("alpn", ValueKind.SequenceOfScalars, SchemaId.Root),
        ("tls", ValueKind.Scalar, SchemaId.Root),
        ("skip-cert-verify", ValueKind.Scalar, SchemaId.Root),
        ("network", ValueKind.Scalar, SchemaId.Root),
        ("ws-opts", ValueKind.Mapping, SchemaId.WsOpts),
        ("grpc-opts", ValueKind.Mapping, SchemaId.GrpcOpts),
        ("flow", ValueKind.Scalar, SchemaId.Root),
        ("client-fingerprint", ValueKind.Scalar, SchemaId.Root),
        ("reality-opts", ValueKind.Mapping, SchemaId.RealityOpts),
        ("obfs", ValueKind.Scalar, SchemaId.Root),
        ("up", ValueKind.Scalar, SchemaId.Root),
        ("down", ValueKind.Scalar, SchemaId.Root),
        ("ip", ValueKind.Scalar, SchemaId.Root),
        ("ipv6", ValueKind.Scalar, SchemaId.Root),
        ("public-key", ValueKind.Scalar, SchemaId.Root),
        ("mtu", ValueKind.Scalar, SchemaId.Root),
        ("reserved", ValueKind.SequenceOfScalars, SchemaId.Root),
        ("persistent-keepalive", ValueKind.Scalar, SchemaId.Root),
        ("remote-dns-resolve", ValueKind.Scalar, SchemaId.Root),
        ("dns", ValueKind.SequenceOfScalars, SchemaId.Root),
        ("allowed-ips", ValueKind.SequenceOfScalars, SchemaId.Root),
        ("username", ValueKind.Scalar, SchemaId.Root),
        ("congestion-controller", ValueKind.Scalar, SchemaId.Root),
        ("udp-relay-mode", ValueKind.Scalar, SchemaId.Root),
        ("reduce-rtt", ValueKind.Scalar, SchemaId.Root),
    ]);

    /// <summary>
    /// Exact-case allowed keys per exit protocol. Enforces that <c>private-key</c> is accepted only on
    /// <c>wireguard</c> and never on TLS-capable protocols where <c>mihomo</c> reads local filesystem paths.
    /// </summary>
    public static FrozenDictionary<string, FrozenSet<string>> ProxyAllowedKeysByType { get; } =
        new Dictionary<string, FrozenSet<string>>(StringComparer.Ordinal)
        {
            ["ss"] = CreateKeySet("name", "type", "server", "port", "password", "cipher", "udp", "plugin", "plugin-opts"),
            ["trojan"] = CreateKeySet(
                "name", "type", "server", "port", "password", "sni", "alpn", "skip-cert-verify", "udp",
                "network", "ws-opts", "grpc-opts"),
            ["vmess"] = CreateKeySet(
                "name", "type", "server", "port", "uuid", "cipher", "alterId", "tls", "servername",
                "skip-cert-verify", "udp", "network", "ws-opts", "grpc-opts"),
            ["vless"] = CreateKeySet(
                "name", "type", "server", "port", "uuid", "flow", "tls", "servername", "skip-cert-verify",
                "udp", "client-fingerprint", "reality-opts", "network", "ws-opts", "grpc-opts"),
            ["hysteria2"] = CreateKeySet(
                "name", "type", "server", "port", "password", "sni", "alpn", "skip-cert-verify",
                "obfs", "up", "down"),
            ["wireguard"] = CreateKeySet(
                "name", "type", "server", "port", "private-key", "pre-shared-key", "ip", "ipv6", "public-key", "mtu",
                "reserved", "persistent-keepalive", "remote-dns-resolve", "dns", "allowed-ips", "udp"),
            ["socks5"] = CreateKeySet(
                "name", "type", "server", "port", "password", "username", "tls", "skip-cert-verify", "udp"),
            ["http"] = CreateKeySet(
                "name", "type", "server", "port", "password", "username", "tls", "skip-cert-verify", "sni"),
            ["tuic"] = CreateKeySet(
                "name", "type", "server", "port", "uuid", "sni", "alpn", "skip-cert-verify",
                "congestion-controller", "udp-relay-mode", "reduce-rtt"),
        }.ToFrozenDictionary(StringComparer.Ordinal);

    public static FrozenDictionary<string, FieldSpec> PluginOptsSchema { get; } = CreateSchema(
    [
        ("mode", ValueKind.Scalar, SchemaId.Root),
        ("host", ValueKind.Scalar, SchemaId.Root),
    ]);

    public static FrozenDictionary<string, FieldSpec> WsOptsSchema { get; } = CreateSchema(
    [
        ("path", ValueKind.Scalar, SchemaId.Root),
        ("headers", ValueKind.Mapping, SchemaId.WsHeaders),
    ]);

    public static FrozenDictionary<string, FieldSpec> WsHeadersSchema { get; } = CreateSchema(
    [
        ("Host", ValueKind.Scalar, SchemaId.Root),
    ]);

    public static FrozenDictionary<string, FieldSpec> GrpcOptsSchema { get; } = CreateSchema(
    [
        ("grpc-service-name", ValueKind.Scalar, SchemaId.Root),
    ]);

    public static FrozenDictionary<string, FieldSpec> RealityOptsSchema { get; } = CreateSchema(
    [
        ("public-key", ValueKind.Scalar, SchemaId.Root),
        ("short-id", ValueKind.Scalar, SchemaId.Root),
    ]);

    public static FrozenDictionary<string, FieldSpec> ProxyProviderEntrySchema { get; } = CreateSchema(
    [
        ("type", ValueKind.Scalar, SchemaId.Root),
        ("path", ValueKind.Scalar, SchemaId.Root),
        ("health-check", ValueKind.Mapping, SchemaId.ProxyProviderHealthCheck),
    ]);

    public static FrozenDictionary<string, FieldSpec> ProxyProviderHealthCheckSchema { get; } = CreateSchema(
    [
        ("enable", ValueKind.Scalar, SchemaId.Root),
        ("url", ValueKind.Scalar, SchemaId.Root),
        ("interval", ValueKind.Scalar, SchemaId.Root),
        ("lazy", ValueKind.Scalar, SchemaId.Root),
    ]);

    public static FrozenDictionary<string, FieldSpec> ProxyGroupItemSchema { get; } = CreateSchema(
    [
        ("name", ValueKind.Scalar, SchemaId.Root),
        ("type", ValueKind.Scalar, SchemaId.Root),
        ("proxies", ValueKind.SequenceOfScalars, SchemaId.Root),
        ("use", ValueKind.SequenceOfScalars, SchemaId.Root),
        ("url", ValueKind.Scalar, SchemaId.Root),
        ("interval", ValueKind.Scalar, SchemaId.Root),
        ("timeout", ValueKind.Scalar, SchemaId.Root),
        ("lazy", ValueKind.Scalar, SchemaId.Root),
        ("strategy", ValueKind.Scalar, SchemaId.Root),
    ]);

    public static FrozenDictionary<string, FieldSpec> RuleProviderEntrySchema { get; } = CreateSchema(
    [
        ("type", ValueKind.Scalar, SchemaId.Root),
        ("behavior", ValueKind.Scalar, SchemaId.Root),
        ("format", ValueKind.Scalar, SchemaId.Root),
        ("path", ValueKind.Scalar, SchemaId.Root),
    ]);

    /// <summary>
    /// Closed top-level schema for promoted <c>proxy-providers</c> YAML files, reusing <see cref="SchemaId.ProxyItem"/>
    /// and <see cref="ProxyAllowedKeysByType"/> so promoted provider files cannot bypass the main config whitelist.
    /// </summary>
    public static FrozenDictionary<string, FieldSpec> ProxyProviderFileSchema { get; } = CreateSchema(
    [
        ("proxies", ValueKind.SequenceOfMappings, SchemaId.ProxyItem),
    ]);

    /// <summary>
    /// Closed top-level schema for promoted <c>rule-providers</c> YAML files.
    /// </summary>
    public static FrozenDictionary<string, FieldSpec> RuleProviderFileSchema { get; } = CreateSchema(
    [
        ("payload", ValueKind.SequenceOfScalars, SchemaId.Root),
    ]);

    public static FrozenDictionary<SchemaId, FrozenDictionary<string, FieldSpec>> ProviderFileSchemas { get; } =
        new Dictionary<SchemaId, FrozenDictionary<string, FieldSpec>>
        {
            [SchemaId.ProxyProviderFile] = ProxyProviderFileSchema,
            [SchemaId.RuleProviderFile] = RuleProviderFileSchema,
        }.ToFrozenDictionary();

    public static FrozenDictionary<SchemaId, FrozenDictionary<string, FieldSpec>> StaticSchemas { get; } =
        new Dictionary<SchemaId, FrozenDictionary<string, FieldSpec>>
        {
            [SchemaId.Root] = RootSchema,
            [SchemaId.Profile] = ProfileSchema,
            [SchemaId.Tun] = TunSchema,
            [SchemaId.Dns] = DnsSchema,
            [SchemaId.DnsFallbackFilter] = DnsFallbackFilterSchema,
            [SchemaId.Sniffer] = SnifferSchema,
            [SchemaId.SnifferSniff] = SnifferSniffSchema,
            [SchemaId.SnifferProtocolEntry] = SnifferProtocolEntrySchema,
            [SchemaId.ProxyItem] = ProxyItemSchema,
            [SchemaId.PluginOpts] = PluginOptsSchema,
            [SchemaId.WsOpts] = WsOptsSchema,
            [SchemaId.WsHeaders] = WsHeadersSchema,
            [SchemaId.GrpcOpts] = GrpcOptsSchema,
            [SchemaId.RealityOpts] = RealityOptsSchema,
            [SchemaId.ProxyProviderEntry] = ProxyProviderEntrySchema,
            [SchemaId.ProxyProviderHealthCheck] = ProxyProviderHealthCheckSchema,
            [SchemaId.ProxyGroupItem] = ProxyGroupItemSchema,
            [SchemaId.RuleProviderEntry] = RuleProviderEntrySchema,
        }.ToFrozenDictionary();

    public static bool TryResolveFieldSpec(SchemaId schema, string key, out FieldSpec spec)
    {
        if (schema == SchemaId.ProxyProvidersMap)
        {
            spec = new FieldSpec(ValueKind.Mapping, SchemaId.ProxyProviderEntry);
            return true;
        }

        if (schema == SchemaId.RuleProvidersMap)
        {
            spec = new FieldSpec(ValueKind.Mapping, SchemaId.RuleProviderEntry);
            return true;
        }

        if (StaticSchemas.TryGetValue(schema, out var map) && map.TryGetValue(key, out spec))
        {
            return true;
        }

        if (ProviderFileSchemas.TryGetValue(schema, out var providerMap) && providerMap.TryGetValue(key, out spec))
        {
            return true;
        }

        spec = default;
        return false;
    }

    public static string FormatExitProtocol(ExitProtocol protocol) => protocol switch
    {
        ExitProtocol.Shadowsocks => "ss",
        ExitProtocol.Trojan => "trojan",
        ExitProtocol.VMess => "vmess",
        ExitProtocol.VLess => "vless",
        ExitProtocol.Hysteria2 => "hysteria2",
        ExitProtocol.WireGuard => "wireguard",
        ExitProtocol.Socks5 => "socks5",
        ExitProtocol.Http => "http",
        ExitProtocol.Tuic => "tuic",
        _ => throw new ArgumentOutOfRangeException(nameof(protocol), protocol, "Unknown exit protocol."),
    };

    private static FrozenDictionary<string, FieldSpec> CreateSchema(
        ReadOnlySpan<(string Key, ValueKind Kind, SchemaId ChildSchema)> entries)
    {
        var dict = new Dictionary<string, FieldSpec>(entries.Length, StringComparer.Ordinal);
        foreach (var (key, kind, childSchema) in entries)
        {
            dict.Add(key, new FieldSpec(kind, childSchema));
        }

        return dict.ToFrozenDictionary(StringComparer.Ordinal);
    }

    private static FrozenSet<string> CreateKeySet(params string[] keys) =>
        FrozenSet.ToFrozenSet(keys, StringComparer.Ordinal);
}
