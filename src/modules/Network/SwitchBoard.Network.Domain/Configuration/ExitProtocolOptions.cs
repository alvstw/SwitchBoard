using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;

namespace SwitchBoard.Network.Domain.Configuration;

/// <summary>
/// Closed protocol-typed option hierarchy for <see cref="ExitSpec"/>.
/// Free-form dictionaries are forbidden; credentials live outside this hierarchy via <see cref="SecretReference"/>.
/// </summary>
// SECURITY INVARIANT: INV-SECRETS-ISOLATED
// Closed protocol-typed exit options prevent arbitrary untrusted keys and keep credential material out of configuration values.
public abstract record ExitProtocolOptions
{
    private const int MaxAlpnEntries = 16;

    private protected ExitProtocolOptions()
    {
    }

    public abstract ExitProtocol Protocol { get; }

    // SECURITY INVARIANT: INV-SECRETS-ISOLATED
    // Retaining a write-only exit secret requires identical endpoint, protocol, and transport/TLS security options.
    public bool HasSameCredentialBinding(ExitProtocolOptions other) => (this, other) switch
    {
        (ShadowsocksExitOptions a, ShadowsocksExitOptions b) =>
            string.Equals(a.Cipher, b.Cipher, StringComparison.Ordinal)
            && string.Equals(a.Plugin, b.Plugin, StringComparison.Ordinal)
            && string.Equals(a.PluginMode, b.PluginMode, StringComparison.Ordinal)
            && string.Equals(a.PluginHost, b.PluginHost, StringComparison.OrdinalIgnoreCase),
        (TrojanExitOptions a, TrojanExitOptions b) =>
            string.Equals(a.Sni, b.Sni, StringComparison.OrdinalIgnoreCase)
            && a.Alpn.SequenceEqual(b.Alpn, StringComparer.Ordinal)
            && a.SkipCertVerify == b.SkipCertVerify
            && string.Equals(a.Network, b.Network, StringComparison.Ordinal)
            && string.Equals(a.WsPath, b.WsPath, StringComparison.Ordinal)
            && string.Equals(a.WsHost, b.WsHost, StringComparison.OrdinalIgnoreCase)
            && string.Equals(a.GrpcServiceName, b.GrpcServiceName, StringComparison.Ordinal),
        (VMessExitOptions a, VMessExitOptions b) =>
            string.Equals(a.Cipher, b.Cipher, StringComparison.Ordinal)
            && a.AlterId == b.AlterId
            && a.Tls == b.Tls
            && string.Equals(a.ServerName, b.ServerName, StringComparison.OrdinalIgnoreCase)
            && a.SkipCertVerify == b.SkipCertVerify
            && string.Equals(a.Network, b.Network, StringComparison.Ordinal)
            && string.Equals(a.WsPath, b.WsPath, StringComparison.Ordinal)
            && string.Equals(a.WsHost, b.WsHost, StringComparison.OrdinalIgnoreCase)
            && string.Equals(a.GrpcServiceName, b.GrpcServiceName, StringComparison.Ordinal),
        (VLessExitOptions a, VLessExitOptions b) =>
            string.Equals(a.Flow, b.Flow, StringComparison.Ordinal)
            && a.Tls == b.Tls
            && string.Equals(a.ServerName, b.ServerName, StringComparison.OrdinalIgnoreCase)
            && a.SkipCertVerify == b.SkipCertVerify
            && string.Equals(a.Network, b.Network, StringComparison.Ordinal)
            && string.Equals(a.WsPath, b.WsPath, StringComparison.Ordinal)
            && string.Equals(a.WsHost, b.WsHost, StringComparison.OrdinalIgnoreCase)
            && string.Equals(a.GrpcServiceName, b.GrpcServiceName, StringComparison.Ordinal)
            && string.Equals(a.ClientFingerprint, b.ClientFingerprint, StringComparison.Ordinal)
            && string.Equals(a.RealityPublicKey, b.RealityPublicKey, StringComparison.Ordinal)
            && string.Equals(a.RealityShortId, b.RealityShortId, StringComparison.Ordinal),
        (Hysteria2ExitOptions a, Hysteria2ExitOptions b) =>
            string.Equals(a.Sni, b.Sni, StringComparison.OrdinalIgnoreCase)
            && a.Alpn.SequenceEqual(b.Alpn, StringComparer.Ordinal)
            && a.SkipCertVerify == b.SkipCertVerify
            && string.Equals(a.Obfs, b.Obfs, StringComparison.Ordinal),
        (WireGuardExitOptions a, WireGuardExitOptions b) =>
            string.Equals(a.Ip, b.Ip, StringComparison.Ordinal)
            && string.Equals(a.PublicKey, b.PublicKey, StringComparison.Ordinal)
            && string.Equals(a.Ipv6, b.Ipv6, StringComparison.Ordinal)
            && a.Reserved.SequenceEqual(b.Reserved),
        (Socks5ExitOptions a, Socks5ExitOptions b) =>
            string.Equals(a.Username, b.Username, StringComparison.Ordinal)
            && a.Tls == b.Tls
            && a.SkipCertVerify == b.SkipCertVerify,
        (HttpExitOptions a, HttpExitOptions b) =>
            string.Equals(a.Username, b.Username, StringComparison.Ordinal)
            && a.Tls == b.Tls
            && a.SkipCertVerify == b.SkipCertVerify
            && string.Equals(a.Sni, b.Sni, StringComparison.OrdinalIgnoreCase),
        (TuicExitOptions a, TuicExitOptions b) =>
            string.Equals(a.Sni, b.Sni, StringComparison.OrdinalIgnoreCase)
            && a.Alpn.SequenceEqual(b.Alpn, StringComparer.Ordinal)
            && a.SkipCertVerify == b.SkipCertVerify,
        _ => false,
    };

    internal static Error? ValidateOptionalToken(string? value, int maxLength, string fieldLabel)
    {
        if (value is not null && !DomainTextRules.IsSafeToken(value, maxLength))
        {
            return new InvalidValueError(
                $"{fieldLabel} must be 1..{maxLength} safe non-whitespace characters.",
                fieldLabel);
        }

        return null;
    }

    internal static Error? ValidateTransportOptions(
        string? network,
        string? wsPath,
        string? wsHost,
        string? grpcServiceName)
    {
        if (ValidateOptionalToken(network, 32, "Network") is { } netError)
        {
            return netError;
        }

        if (wsPath is not null
            && (!DomainTextRules.IsBoundedVisibleText(wsPath, 512) || DomainTextRules.ContainsPathTraversal(wsPath)))
        {
            return new InvalidValueError(
                "WsPath must be 1..512 non-control characters without '..' traversal.",
                nameof(wsPath));
        }

        if (ValidateOptionalToken(wsHost, NetworkLimits.MaxHostLength, "WsHost") is { } wsHostError)
        {
            return wsHostError;
        }

        if (grpcServiceName is not null && !DomainTextRules.IsBoundedVisibleText(grpcServiceName, 256))
        {
            return new InvalidValueError(
                "GrpcServiceName must be 1..256 non-control characters.",
                nameof(grpcServiceName));
        }

        return null;
    }

    internal static Result<IReadOnlyList<string>> ValidateAndCopyAlpn(IReadOnlyList<string>? alpn)
    {
        if (alpn is null || alpn.Count == 0)
        {
            return Result.Success<IReadOnlyList<string>>([]);
        }

        if (alpn.Count > MaxAlpnEntries)
        {
            return new CollectionCapExceededError("alpn", alpn.Count, MaxAlpnEntries);
        }

        var copy = new string[alpn.Count];
        for (var i = 0; i < alpn.Count; i++)
        {
            if (!DomainTextRules.IsSafeToken(alpn[i], 64))
            {
                return new InvalidValueError(
                    $"ALPN entry at index {i} must be 1..64 safe non-whitespace characters.",
                    nameof(alpn));
            }

            copy[i] = alpn[i];
        }

        return Result.Success<IReadOnlyList<string>>(copy);
    }
}

public sealed record ShadowsocksExitOptions : ExitProtocolOptions
{
    public string Cipher { get; }

    public bool Udp { get; }

    public string? Plugin { get; }

    public string? PluginMode { get; }

    public string? PluginHost { get; }

    public override ExitProtocol Protocol => ExitProtocol.Shadowsocks;

    private ShadowsocksExitOptions(
        string cipher,
        bool udp,
        string? plugin,
        string? pluginMode,
        string? pluginHost)
    {
        Cipher = cipher;
        Udp = udp;
        Plugin = plugin;
        PluginMode = pluginMode;
        PluginHost = pluginHost;
    }

    public static Result<ShadowsocksExitOptions> Create(
        string? cipher,
        bool udp = true,
        string? plugin = null,
        string? pluginMode = null,
        string? pluginHost = null)
    {
        if (!DomainTextRules.IsSafeToken(cipher, 64))
        {
            return new InvalidValueError(
                "Shadowsocks Cipher must be a non-blank token of 1..64 safe characters.",
                nameof(cipher));
        }

        if (plugin is not null
            && (!DomainTextRules.IsSafeToken(plugin, 64) || DomainTextRules.ContainsPathTraversal(plugin)))
        {
            return new InvalidValueError(
                "Shadowsocks Plugin must be 1..64 safe characters without path traversal.",
                nameof(plugin));
        }

        if (ValidateOptionalToken(pluginMode, 64, "PluginMode") is { } modeErr)
        {
            return modeErr;
        }

        if (ValidateOptionalToken(pluginHost, NetworkLimits.MaxHostLength, "PluginHost") is { } hostErr)
        {
            return hostErr;
        }

        return new ShadowsocksExitOptions(cipher, udp, plugin, pluginMode, pluginHost);
    }
}

public sealed record TrojanExitOptions : ExitProtocolOptions
{
    public string? Sni { get; }

    public IReadOnlyList<string> Alpn { get; }

    public bool SkipCertVerify { get; }

    public bool Udp { get; }

    public string? Network { get; }

    public string? WsPath { get; }

    public string? WsHost { get; }

    public string? GrpcServiceName { get; }

    public override ExitProtocol Protocol => ExitProtocol.Trojan;

    private TrojanExitOptions(
        string? sni,
        IReadOnlyList<string> alpn,
        bool skipCertVerify,
        bool udp,
        string? network,
        string? wsPath,
        string? wsHost,
        string? grpcServiceName)
    {
        Sni = sni;
        Alpn = alpn;
        SkipCertVerify = skipCertVerify;
        Udp = udp;
        Network = network;
        WsPath = wsPath;
        WsHost = wsHost;
        GrpcServiceName = grpcServiceName;
    }

    public static Result<TrojanExitOptions> Create(
        string? sni = null,
        IReadOnlyList<string>? alpn = null,
        bool skipCertVerify = false,
        bool udp = true,
        string? network = null,
        string? wsPath = null,
        string? wsHost = null,
        string? grpcServiceName = null)
    {
        if (ValidateOptionalToken(sni, NetworkLimits.MaxHostLength, "SNI") is { } sniErr)
        {
            return sniErr;
        }

        var alpnResult = ValidateAndCopyAlpn(alpn);
        if (alpnResult.IsFailure)
        {
            return alpnResult.Error;
        }

        if (ValidateTransportOptions(network, wsPath, wsHost, grpcServiceName) is { } transportErr)
        {
            return transportErr;
        }

        return new TrojanExitOptions(
            sni,
            alpnResult.Value,
            skipCertVerify,
            udp,
            network,
            wsPath,
            wsHost,
            grpcServiceName);
    }

    public bool Equals(TrojanExitOptions? other) =>
        other is not null
        && base.Equals(other)
        && string.Equals(Sni, other.Sni, StringComparison.Ordinal)
        && DomainTextRules.StringSequenceEquals(Alpn, other.Alpn)
        && SkipCertVerify == other.SkipCertVerify
        && Udp == other.Udp
        && string.Equals(Network, other.Network, StringComparison.Ordinal)
        && string.Equals(WsPath, other.WsPath, StringComparison.Ordinal)
        && string.Equals(WsHost, other.WsHost, StringComparison.Ordinal)
        && string.Equals(GrpcServiceName, other.GrpcServiceName, StringComparison.Ordinal);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(base.GetHashCode());
        hash.Add(Sni, StringComparer.Ordinal);
        DomainTextRules.AddStringSequenceHash(ref hash, Alpn);
        hash.Add(SkipCertVerify);
        hash.Add(Udp);
        hash.Add(Network, StringComparer.Ordinal);
        hash.Add(WsPath, StringComparer.Ordinal);
        hash.Add(WsHost, StringComparer.Ordinal);
        hash.Add(GrpcServiceName, StringComparer.Ordinal);
        return hash.ToHashCode();
    }
}

public sealed record VMessExitOptions : ExitProtocolOptions
{
    public string Cipher { get; }

    public int AlterId { get; }

    public bool Tls { get; }

    public string? ServerName { get; }

    public bool SkipCertVerify { get; }

    public bool Udp { get; }

    public string? Network { get; }

    public string? WsPath { get; }

    public string? WsHost { get; }

    public string? GrpcServiceName { get; }

    public override ExitProtocol Protocol => ExitProtocol.VMess;

    private VMessExitOptions(
        string cipher,
        int alterId,
        bool tls,
        string? serverName,
        bool skipCertVerify,
        bool udp,
        string? network,
        string? wsPath,
        string? wsHost,
        string? grpcServiceName)
    {
        Cipher = cipher;
        AlterId = alterId;
        Tls = tls;
        ServerName = serverName;
        SkipCertVerify = skipCertVerify;
        Udp = udp;
        Network = network;
        WsPath = wsPath;
        WsHost = wsHost;
        GrpcServiceName = grpcServiceName;
    }

    public static Result<VMessExitOptions> Create(
        string? cipher = "auto",
        int alterId = 0,
        bool tls = true,
        string? serverName = null,
        bool skipCertVerify = false,
        bool udp = true,
        string? network = null,
        string? wsPath = null,
        string? wsHost = null,
        string? grpcServiceName = null)
    {
        if (!DomainTextRules.IsSafeToken(cipher, 64))
        {
            return new InvalidValueError(
                "VMess Cipher must be a non-blank token of 1..64 safe characters.",
                nameof(cipher));
        }

        if (alterId is < 0 or > 65535)
        {
            return new InvalidValueError("VMess AlterId must be between 0 and 65535.", nameof(alterId));
        }

        if (ValidateOptionalToken(serverName, NetworkLimits.MaxHostLength, "ServerName") is { } sniErr)
        {
            return sniErr;
        }

        if (ValidateTransportOptions(network, wsPath, wsHost, grpcServiceName) is { } transportErr)
        {
            return transportErr;
        }

        return new VMessExitOptions(
            cipher,
            alterId,
            tls,
            serverName,
            skipCertVerify,
            udp,
            network,
            wsPath,
            wsHost,
            grpcServiceName);
    }
}

public sealed record VLessExitOptions : ExitProtocolOptions
{
    public string? Flow { get; }

    public bool Tls { get; }

    public string? ServerName { get; }

    public bool SkipCertVerify { get; }

    public bool Udp { get; }

    public string? Network { get; }

    public string? WsPath { get; }

    public string? WsHost { get; }

    public string? GrpcServiceName { get; }

    public string? ClientFingerprint { get; }

    public string? RealityPublicKey { get; }

    public string? RealityShortId { get; }

    public override ExitProtocol Protocol => ExitProtocol.VLess;

    private VLessExitOptions(
        string? flow,
        bool tls,
        string? serverName,
        bool skipCertVerify,
        bool udp,
        string? network,
        string? wsPath,
        string? wsHost,
        string? grpcServiceName,
        string? clientFingerprint,
        string? realityPublicKey,
        string? realityShortId)
    {
        Flow = flow;
        Tls = tls;
        ServerName = serverName;
        SkipCertVerify = skipCertVerify;
        Udp = udp;
        Network = network;
        WsPath = wsPath;
        WsHost = wsHost;
        GrpcServiceName = grpcServiceName;
        ClientFingerprint = clientFingerprint;
        RealityPublicKey = realityPublicKey;
        RealityShortId = realityShortId;
    }

    public static Result<VLessExitOptions> Create(
        string? flow = null,
        bool tls = true,
        string? serverName = null,
        bool skipCertVerify = false,
        bool udp = true,
        string? network = null,
        string? wsPath = null,
        string? wsHost = null,
        string? grpcServiceName = null,
        string? clientFingerprint = null,
        string? realityPublicKey = null,
        string? realityShortId = null)
    {
        if (ValidateOptionalToken(flow, 64, "Flow") is { } flowErr)
        {
            return flowErr;
        }

        if (ValidateOptionalToken(serverName, NetworkLimits.MaxHostLength, "ServerName") is { } sniErr)
        {
            return sniErr;
        }

        if (ValidateOptionalToken(clientFingerprint, 64, "ClientFingerprint") is { } fpErr)
        {
            return fpErr;
        }

        if (ValidateOptionalToken(realityPublicKey, 128, "RealityPublicKey") is { } pkErr)
        {
            return pkErr;
        }

        if (ValidateOptionalToken(realityShortId, 64, "RealityShortId") is { } sidErr)
        {
            return sidErr;
        }

        if (ValidateTransportOptions(network, wsPath, wsHost, grpcServiceName) is { } transportErr)
        {
            return transportErr;
        }

        return new VLessExitOptions(
            flow,
            tls,
            serverName,
            skipCertVerify,
            udp,
            network,
            wsPath,
            wsHost,
            grpcServiceName,
            clientFingerprint,
            realityPublicKey,
            realityShortId);
    }
}

public sealed record Hysteria2ExitOptions : ExitProtocolOptions
{
    public string? Sni { get; }

    public IReadOnlyList<string> Alpn { get; }

    public bool SkipCertVerify { get; }

    public string? Obfs { get; }

    public string? Up { get; }

    public string? Down { get; }

    public override ExitProtocol Protocol => ExitProtocol.Hysteria2;

    private Hysteria2ExitOptions(
        string? sni,
        IReadOnlyList<string> alpn,
        bool skipCertVerify,
        string? obfs,
        string? up,
        string? down)
    {
        Sni = sni;
        Alpn = alpn;
        SkipCertVerify = skipCertVerify;
        Obfs = obfs;
        Up = up;
        Down = down;
    }

    public static Result<Hysteria2ExitOptions> Create(
        string? sni = null,
        IReadOnlyList<string>? alpn = null,
        bool skipCertVerify = false,
        string? obfs = null,
        string? up = null,
        string? down = null)
    {
        if (ValidateOptionalToken(sni, NetworkLimits.MaxHostLength, "SNI") is { } sniErr)
        {
            return sniErr;
        }

        var alpnResult = ValidateAndCopyAlpn(alpn);
        if (alpnResult.IsFailure)
        {
            return alpnResult.Error;
        }

        if (ValidateOptionalToken(obfs, 64, "Obfs") is { } obfsErr)
        {
            return obfsErr;
        }

        if (up is not null && !DomainTextRules.IsBoundedVisibleText(up, 64))
        {
            return new InvalidValueError("Hysteria2 Up must be 1..64 non-control characters.", nameof(up));
        }

        if (down is not null && !DomainTextRules.IsBoundedVisibleText(down, 64))
        {
            return new InvalidValueError("Hysteria2 Down must be 1..64 non-control characters.", nameof(down));
        }

        return new Hysteria2ExitOptions(sni, alpnResult.Value, skipCertVerify, obfs, up, down);
    }

    public bool Equals(Hysteria2ExitOptions? other) =>
        other is not null
        && base.Equals(other)
        && string.Equals(Sni, other.Sni, StringComparison.Ordinal)
        && DomainTextRules.StringSequenceEquals(Alpn, other.Alpn)
        && SkipCertVerify == other.SkipCertVerify
        && string.Equals(Obfs, other.Obfs, StringComparison.Ordinal)
        && string.Equals(Up, other.Up, StringComparison.Ordinal)
        && string.Equals(Down, other.Down, StringComparison.Ordinal);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(base.GetHashCode());
        hash.Add(Sni, StringComparer.Ordinal);
        DomainTextRules.AddStringSequenceHash(ref hash, Alpn);
        hash.Add(SkipCertVerify);
        hash.Add(Obfs, StringComparer.Ordinal);
        hash.Add(Up, StringComparer.Ordinal);
        hash.Add(Down, StringComparer.Ordinal);
        return hash.ToHashCode();
    }
}

public sealed record WireGuardExitOptions : ExitProtocolOptions
{
    public const int MaxDnsServers = 16;
    public const int MaxAllowedIps = 64;

    public string Ip { get; }

    public string PublicKey { get; }

    public string? Ipv6 { get; }

    public int? Mtu { get; }

    public IReadOnlyList<byte> Reserved { get; }

    public bool Udp { get; }

    public int? PersistentKeepalive { get; }

    public bool RemoteDnsResolve { get; }

    public IReadOnlyList<string> Dns { get; }

    public IReadOnlyList<NetworkCidr> AllowedIps { get; }

    public override ExitProtocol Protocol => ExitProtocol.WireGuard;

    private WireGuardExitOptions(
        string ip,
        string publicKey,
        string? ipv6,
        int? mtu,
        IReadOnlyList<byte> reserved,
        bool udp,
        int? persistentKeepalive,
        bool remoteDnsResolve,
        IReadOnlyList<string> dns,
        IReadOnlyList<NetworkCidr> allowedIps)
    {
        Ip = ip;
        PublicKey = publicKey;
        Ipv6 = ipv6;
        Mtu = mtu;
        Reserved = reserved;
        Udp = udp;
        PersistentKeepalive = persistentKeepalive;
        RemoteDnsResolve = remoteDnsResolve;
        Dns = dns;
        AllowedIps = allowedIps;
    }

    public static Result<WireGuardExitOptions> Create(
        string? ip,
        string? publicKey,
        string? ipv6 = null,
        int? mtu = null,
        IReadOnlyList<byte>? reserved = null,
        bool udp = true,
        int? persistentKeepalive = null,
        bool remoteDnsResolve = false,
        IReadOnlyList<string>? dns = null,
        IReadOnlyList<NetworkCidr>? allowedIps = null)
    {
        if (!IsValidWireGuardAddress(ip, expectIpv4: true))
        {
            return new InvalidValueError("WireGuard Ip must be a valid IPv4 address or IPv4 CIDR.", nameof(ip));
        }

        if (ipv6 is not null && !IsValidWireGuardAddress(ipv6, expectIpv4: false))
        {
            return new InvalidValueError(
                "WireGuard Ipv6 must be a valid IPv6 address or IPv6 CIDR when set.",
                nameof(ipv6));
        }

        if (!DomainTextRules.IsSafeToken(publicKey, 128))
        {
            return new InvalidValueError(
                "WireGuard PublicKey must be a non-blank token of 1..128 safe characters.",
                nameof(publicKey));
        }

        if (mtu is < 1280 or > 9000)
        {
            return new InvalidValueError("WireGuard MTU must be between 1280 and 9000 when set.", nameof(mtu));
        }

        if (persistentKeepalive is < 1 or > 65535)
        {
            return new InvalidValueError(
                "WireGuard PersistentKeepalive must be between 1 and 65535 seconds when set.",
                nameof(persistentKeepalive));
        }

        byte[] reservedCopy;
        if (reserved is null || reserved.Count == 0)
        {
            reservedCopy = [];
        }
        else if (reserved.Count == 3)
        {
            reservedCopy = [reserved[0], reserved[1], reserved[2]];
        }
        else
        {
            return new InvalidValueError("WireGuard Reserved must contain either 0 or 3 bytes.", nameof(reserved));
        }

        string[] dnsCopy;
        if (dns is null || dns.Count == 0)
        {
            dnsCopy = [];
        }
        else
        {
            if (dns.Count > MaxDnsServers)
            {
                return new CollectionCapExceededError("wireguard.dns", dns.Count, MaxDnsServers);
            }

            dnsCopy = new string[dns.Count];
            for (var i = 0; i < dns.Count; i++)
            {
                var entry = dns[i];
                if (!DomainTextRules.IsSafeToken(entry, 256)
                    || !DomainTextRules.TryExtractResolverHost(entry, out _, out var egressTag)
                    || egressTag is not null)
                {
                    return new InvalidValueError(
                        $"WireGuard DNS entry at index {i} must be a valid resolver without an egress tag.",
                        nameof(dns));
                }

                dnsCopy[i] = entry;
            }
        }

        NetworkCidr[] allowedIpsCopy;
        if (allowedIps is null || allowedIps.Count == 0)
        {
            allowedIpsCopy = [];
        }
        else
        {
            if (allowedIps.Count > MaxAllowedIps)
            {
                return new CollectionCapExceededError("wireguard.allowedIps", allowedIps.Count, MaxAllowedIps);
            }

            allowedIpsCopy = new NetworkCidr[allowedIps.Count];
            for (var i = 0; i < allowedIps.Count; i++)
            {
                var cidr = allowedIps[i];
                if (cidr is null)
                {
                    return new InvalidValueError(
                        $"WireGuard AllowedIps entry at index {i} must not be null.",
                        nameof(allowedIps));
                }

                allowedIpsCopy[i] = cidr;
            }
        }

        return new WireGuardExitOptions(
            ip!,
            publicKey,
            ipv6,
            mtu,
            reservedCopy,
            udp,
            persistentKeepalive,
            remoteDnsResolve,
            dnsCopy,
            allowedIpsCopy);
    }

    public bool Equals(WireGuardExitOptions? other) =>
        other is not null
        && base.Equals(other)
        && string.Equals(Ip, other.Ip, StringComparison.Ordinal)
        && string.Equals(PublicKey, other.PublicKey, StringComparison.Ordinal)
        && string.Equals(Ipv6, other.Ipv6, StringComparison.Ordinal)
        && Mtu == other.Mtu
        && DomainTextRules.SequenceEquals(Reserved, other.Reserved)
        && Udp == other.Udp
        && PersistentKeepalive == other.PersistentKeepalive
        && RemoteDnsResolve == other.RemoteDnsResolve
        && DomainTextRules.StringSequenceEquals(Dns, other.Dns)
        && DomainTextRules.SequenceEquals(AllowedIps, other.AllowedIps);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(base.GetHashCode());
        hash.Add(Ip, StringComparer.Ordinal);
        hash.Add(PublicKey, StringComparer.Ordinal);
        hash.Add(Ipv6, StringComparer.Ordinal);
        hash.Add(Mtu);
        DomainTextRules.AddSequenceHash(ref hash, Reserved);
        hash.Add(Udp);
        hash.Add(PersistentKeepalive);
        hash.Add(RemoteDnsResolve);
        DomainTextRules.AddStringSequenceHash(ref hash, Dns);
        DomainTextRules.AddSequenceHash(ref hash, AllowedIps);
        return hash.ToHashCode();
    }

    private static bool IsValidWireGuardAddress(string? value, bool expectIpv4)
    {
        if (!DomainTextRules.IsSafeToken(value, 49))
        {
            return false;
        }

        if (value.Contains('/'))
        {
            var cidr = NetworkCidr.Create(value);
            return cidr.IsSuccess && cidr.Value.IsIpv4 == expectIpv4;
        }

        return DomainTextRules.TryParseStrictIpAddress(value, out _, out var isIpv4)
            && isIpv4 == expectIpv4;
    }
}

public sealed record Socks5ExitOptions : ExitProtocolOptions
{
    public string? Username { get; }

    public bool Tls { get; }

    public bool SkipCertVerify { get; }

    public bool Udp { get; }

    public override ExitProtocol Protocol => ExitProtocol.Socks5;

    private Socks5ExitOptions(string? username, bool tls, bool skipCertVerify, bool udp)
    {
        Username = username;
        Tls = tls;
        SkipCertVerify = skipCertVerify;
        Udp = udp;
    }

    public static Result<Socks5ExitOptions> Create(
        string? username = null,
        bool tls = false,
        bool skipCertVerify = false,
        bool udp = true)
    {
        if (username is not null && !DomainTextRules.IsBoundedVisibleText(username, 128))
        {
            return new InvalidValueError(
                "Socks5 Username must be 1..128 non-control characters.",
                nameof(username));
        }

        return new Socks5ExitOptions(username, tls, skipCertVerify, udp);
    }
}

public sealed record HttpExitOptions : ExitProtocolOptions
{
    public string? Username { get; }

    public bool Tls { get; }

    public bool SkipCertVerify { get; }

    public string? Sni { get; }

    public override ExitProtocol Protocol => ExitProtocol.Http;

    private HttpExitOptions(string? username, bool tls, bool skipCertVerify, string? sni)
    {
        Username = username;
        Tls = tls;
        SkipCertVerify = skipCertVerify;
        Sni = sni;
    }

    public static Result<HttpExitOptions> Create(
        string? username = null,
        bool tls = false,
        bool skipCertVerify = false,
        string? sni = null)
    {
        if (username is not null && !DomainTextRules.IsBoundedVisibleText(username, 128))
        {
            return new InvalidValueError(
                "HTTP Username must be 1..128 non-control characters.",
                nameof(username));
        }

        if (ValidateOptionalToken(sni, NetworkLimits.MaxHostLength, "SNI") is { } sniErr)
        {
            return sniErr;
        }

        return new HttpExitOptions(username, tls, skipCertVerify, sni);
    }
}

public sealed record TuicExitOptions : ExitProtocolOptions
{
    public string? Sni { get; }

    public IReadOnlyList<string> Alpn { get; }

    public bool SkipCertVerify { get; }

    public string? CongestionController { get; }

    public string? UdpRelayMode { get; }

    public bool ReduceRtt { get; }

    public override ExitProtocol Protocol => ExitProtocol.Tuic;

    private TuicExitOptions(
        string? sni,
        IReadOnlyList<string> alpn,
        bool skipCertVerify,
        string? congestionController,
        string? udpRelayMode,
        bool reduceRtt)
    {
        Sni = sni;
        Alpn = alpn;
        SkipCertVerify = skipCertVerify;
        CongestionController = congestionController;
        UdpRelayMode = udpRelayMode;
        ReduceRtt = reduceRtt;
    }

    public static Result<TuicExitOptions> Create(
        string? sni = null,
        IReadOnlyList<string>? alpn = null,
        bool skipCertVerify = false,
        string? congestionController = null,
        string? udpRelayMode = null,
        bool reduceRtt = false)
    {
        if (ValidateOptionalToken(sni, NetworkLimits.MaxHostLength, "SNI") is { } sniErr)
        {
            return sniErr;
        }

        var alpnResult = ValidateAndCopyAlpn(alpn);
        if (alpnResult.IsFailure)
        {
            return alpnResult.Error;
        }

        if (ValidateOptionalToken(congestionController, 64, "CongestionController") is { } ccErr)
        {
            return ccErr;
        }

        if (ValidateOptionalToken(udpRelayMode, 32, "UdpRelayMode") is { } modeErr)
        {
            return modeErr;
        }

        return new TuicExitOptions(
            sni,
            alpnResult.Value,
            skipCertVerify,
            congestionController,
            udpRelayMode,
            reduceRtt);
    }

    public bool Equals(TuicExitOptions? other) =>
        other is not null
        && base.Equals(other)
        && string.Equals(Sni, other.Sni, StringComparison.Ordinal)
        && DomainTextRules.StringSequenceEquals(Alpn, other.Alpn)
        && SkipCertVerify == other.SkipCertVerify
        && string.Equals(CongestionController, other.CongestionController, StringComparison.Ordinal)
        && string.Equals(UdpRelayMode, other.UdpRelayMode, StringComparison.Ordinal)
        && ReduceRtt == other.ReduceRtt;

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(base.GetHashCode());
        hash.Add(Sni, StringComparer.Ordinal);
        DomainTextRules.AddStringSequenceHash(ref hash, Alpn);
        hash.Add(SkipCertVerify);
        hash.Add(CongestionController, StringComparer.Ordinal);
        hash.Add(UdpRelayMode, StringComparer.Ordinal);
        hash.Add(ReduceRtt);
        return hash.ToHashCode();
    }
}
