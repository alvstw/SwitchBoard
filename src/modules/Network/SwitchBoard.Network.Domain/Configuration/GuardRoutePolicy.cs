using System.Globalization;
using System.Net;
using SwitchBoard.Kernel;

namespace SwitchBoard.Network.Domain.Configuration;

/// <summary>
/// Authoritative Strategy 2 shadow guard-tunnel and split-prefix engine-tunnel route geometry,
/// expressed strictly in SwitchBoard domain terms.
/// </summary>
// SECURITY INVARIANT: INV-GUARD-ROUTES-DISJOINT
// Strategy 2 installs 8 coarse non-zero IPv4 routes and 2 non-zero IPv6 routes on the guard tunnel
// (never zero-network 0.0.0.0/* or ::/*). The engine tunnel installs 16 IPv4 and 4 IPv6 /(k+1) split
// prefixes strictly narrower than the guard routes so longest-prefix match prefers the engine tunnel
// while alive and fails closed to the guard tunnel when the engine exits without route collision.
public static class GuardRoutePolicy
{
    public const string GuardLinkIpv4Local = "198.19.255.1";

    public const string GuardLinkIpv4Peer = "198.19.255.2";

    public static NetworkCidr GuardLinkIpv4Cidr { get; } = ParseKnownCidr("198.19.255.0/30");

    public const string GuardLinkIpv6Local = "fd5b:5b5b::1";

    public const string? GuardLinkIpv6Peer = null;

    public static NetworkCidr GuardLinkIpv6Cidr { get; } = ParseKnownCidr("fd5b:5b5b::/126");

    public static IReadOnlyList<NetworkCidr> GuardIpv4Routes { get; } = ParseKnownCidrs(
    [
        "1.0.0.0/8",
        "2.0.0.0/7",
        "4.0.0.0/6",
        "8.0.0.0/5",
        "16.0.0.0/4",
        "32.0.0.0/3",
        "64.0.0.0/2",
        "128.0.0.0/1",
    ]);

    public static IReadOnlyList<NetworkCidr> GuardIpv6Routes { get; } = ParseKnownCidrs(
    [
        "2000::/3",
        "fc00::/7",
    ]);

    public static IReadOnlyList<NetworkCidr> DefaultEngineIpv4Routes { get; } = ParseKnownCidrs(
    [
        "1.0.0.0/9",
        "1.128.0.0/9",
        "2.0.0.0/8",
        "3.0.0.0/8",
        "4.0.0.0/7",
        "6.0.0.0/7",
        "8.0.0.0/6",
        "12.0.0.0/6",
        "16.0.0.0/5",
        "24.0.0.0/5",
        "32.0.0.0/4",
        "48.0.0.0/4",
        "64.0.0.0/3",
        "96.0.0.0/3",
        "128.0.0.0/2",
        "192.0.0.0/2",
    ]);

    public static IReadOnlyList<NetworkCidr> DefaultEngineIpv6Routes { get; } = ParseKnownCidrs(
    [
        "2000::/4",
        "3000::/4",
        "fc00::/8",
        "fd00::/8",
    ]);

    public static IReadOnlyList<NetworkCidr> MandatoryExcludeIpv4 { get; } = ParseKnownCidrs(
    [
        "0.0.0.0/8",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4",
    ]);

    public static IReadOnlyList<NetworkCidr> MandatoryExcludeIpv6 { get; } = ParseKnownCidrs(
    [
        "fe80::/10",
        "ff00::/8",
    ]);

    public static IReadOnlyList<string> DefaultDnsHijackEndpoints { get; } =
    [
        "any:53",
        "tcp://any:53",
    ];

    public static SyntheticIpPool DefaultSyntheticIpPool { get; } =
        SyntheticIpPool.Create("198.18.0.0/16").Value;

    public static IReadOnlyList<string> MandatoryBypassHosts { get; } = ["127.0.0.1", "localhost", "*.localhost", "::1"];

    public static IReadOnlyList<string> MandatorySyntheticIpBypassPatterns { get; } = ["localhost", "*.localhost"];

    public static IReadOnlyList<string> DefaultSyntheticIpBypassPatterns { get; } =
    [
        .. MandatorySyntheticIpBypassPatterns,
        "*.local",
        "*.lan",
    ];

    public static IReadOnlyList<string> DefaultBypassHosts { get; } =
    [
        .. MandatoryBypassHosts,
        "*.local",
        "169.254/16",
    ];

    public static IReadOnlyList<string> DefaultBootstrapNameservers { get; } =
    [
        "https://1.1.1.1/dns-query",
        "https://8.8.8.8/dns-query",
    ];

    public static IReadOnlyList<string> DefaultNameservers { get; } =
    [
        "https://1.1.1.1/dns-query",
    ];

    public static SafeHttpUrl DefaultHealthCheckUrl { get; } =
        SafeHttpUrl.Create("https://www.gstatic.com/generate_204").Value;

    private static NetworkCidr ParseKnownCidr(string text) => NetworkCidr.Create(text).Value;

    private static IReadOnlyList<NetworkCidr> ParseKnownCidrs(string[] cidrs)
    {
        var list = new NetworkCidr[cidrs.Length];
        for (var i = 0; i < cidrs.Length; i++)
        {
            list[i] = ParseKnownCidr(cidrs[i]);
        }

        return list;
    }
}

/// <summary>
/// Loopback-only DNS listener endpoint (<c>127.0.0.1:&lt;port&gt;</c> or <c>[::1]:&lt;port&gt;</c>).
/// </summary>
// SECURITY INVARIANT: INV-DNS-LOOPBACK
// The engine DNS listener must bind strictly to a loopback IP literal (127.0.0.1:<port> or [::1]:<port>).
public sealed record LoopbackListenEndpoint
{
    public static readonly LoopbackListenEndpoint Default = new("127.0.0.1", 53, "127.0.0.1:53");

    public string Host { get; }

    public int Port { get; }

    public string Value { get; }

    public bool IsIpv4 => !Host.Contains(':');

    private LoopbackListenEndpoint(string host, int port, string value)
    {
        Host = host;
        Port = port;
        Value = value;
    }

    public static Result<LoopbackListenEndpoint> Create(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)
            || DomainTextRules.ContainsDisallowedChars(raw)
            || DomainTextRules.ContainsWhitespace(raw))
        {
            return new InvalidValueError(
                "Dns.Listen must bind strictly to a loopback address (127.0.0.1:<port> or [::1]:<port>).",
                nameof(raw));
        }

        string hostPart;
        string portPart;
        bool bracketed;
        if (raw.StartsWith('['))
        {
            var close = raw.IndexOf(']');
            if (close <= 1 || close + 2 >= raw.Length || raw[close + 1] != ':')
            {
                return new InvalidValueError(
                    "Dns.Listen IPv6 endpoint must use '[::1]:<port>' format.",
                    nameof(raw));
            }

            hostPart = raw[1..close];
            portPart = raw[(close + 2)..];
            bracketed = true;
        }
        else
        {
            var colon = raw.LastIndexOf(':');
            if (colon <= 0 || colon + 1 >= raw.Length || raw.IndexOf(':') != colon)
            {
                return new InvalidValueError(
                    "Dns.Listen must bind strictly to a loopback address (127.0.0.1:<port> or [::1]:<port>).",
                    nameof(raw));
            }

            hostPart = raw[..colon];
            portPart = raw[(colon + 1)..];
            bracketed = false;
        }

        if (!DomainTextRules.TryParsePort(portPart, out var port))
        {
            return new InvalidValueError("Dns.Listen port must be between 1 and 65535.", nameof(raw));
        }

        if (!DomainTextRules.TryParseStrictIpAddress(hostPart, out var ip, out var isIpv4)
            || !IPAddress.IsLoopback(ip))
        {
            return new InvalidValueError(
                "Dns.Listen must bind strictly to a loopback address (127.0.0.1:<port> or [::1]:<port>).",
                nameof(raw));
        }

        if (bracketed && isIpv4)
        {
            return new InvalidValueError("IPv4 Dns.Listen must not be wrapped in brackets.", nameof(raw));
        }

        if (!bracketed && !isIpv4)
        {
            return new InvalidValueError("IPv6 Dns.Listen must be wrapped in brackets as '[::1]:<port>'.", nameof(raw));
        }

        var canonicalHost = ip.ToString();
        var canonicalValue = isIpv4
            ? $"{canonicalHost}:{port.ToString(CultureInfo.InvariantCulture)}"
            : $"[{canonicalHost}]:{port.ToString(CultureInfo.InvariantCulture)}";

        if (canonicalValue == Default.Value)
        {
            return Default;
        }

        return new LoopbackListenEndpoint(canonicalHost, port, canonicalValue);
    }

    public override string ToString() => Value;
}

/// <summary>
/// IPv4 synthetic-IP pool (<c>/12../24</c>) guaranteed strictly disjoint from <see cref="GuardRoutePolicy.GuardLinkIpv4Cidr"/>.
/// </summary>
// SECURITY INVARIANT: INV-GUARD-ROUTES-DISJOINT
// SyntheticIpPool must be an IPv4 /12../24 block strictly disjoint from GuardRoutePolicy.GuardLinkIpv4Cidr
// (198.19.255.0/30) so synthetic DNS addresses and session DNS (.2) never overlap the guard tunnel link.
public sealed record SyntheticIpPool
{
    public NetworkCidr Cidr { get; }

    public string HostOneIp { get; }

    public string HostOneCidr { get; }

    public string SessionDnsIpv4 { get; }

    private SyntheticIpPool(NetworkCidr cidr, string hostOneIp, string hostOneCidr, string sessionDnsIpv4)
    {
        Cidr = cidr;
        HostOneIp = hostOneIp;
        HostOneCidr = hostOneCidr;
        SessionDnsIpv4 = sessionDnsIpv4;
    }

    public static Result<SyntheticIpPool> Create(string? raw)
    {
        var parsed = NetworkCidr.Create(raw);
        return parsed.IsFailure ? parsed.Error : Create(parsed.Value);
    }

    public static Result<SyntheticIpPool> Create(NetworkCidr cidr)
    {
        ArgumentNullException.ThrowIfNull(cidr);

        if (!cidr.IsIpv4 || cidr.PrefixLength is < 12 or > 24)
        {
            return new InvalidValueError(
                "SyntheticIpPool must be a valid IPv4 CIDR with prefix length between 12 and 24.",
                nameof(cidr));
        }

        if (cidr.Overlaps(GuardRoutePolicy.GuardLinkIpv4Cidr))
        {
            return new GuardLinkOverlapError(cidr.Value, GuardRoutePolicy.GuardLinkIpv4Cidr.Value);
        }

        var hostOneIp = cidr.DeriveHostOneIp();
        var hostOneCidr = cidr.DeriveHostOneCidr();
        var sessionDnsIpv4 = cidr.DeriveHostTwoIp();
        if (hostOneIp is null || hostOneCidr is null || sessionDnsIpv4 is null)
        {
            return new InvalidValueError("SyntheticIpPool cannot derive host .1/.2 addresses.", nameof(cidr));
        }

        return new SyntheticIpPool(cidr, hostOneIp, hostOneCidr, sessionDnsIpv4);
    }

    public override string ToString() => Cidr.Value;
}
