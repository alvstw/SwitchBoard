using System.Text.Json;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Configuration;
using static SwitchBoard.Network.Internal.Configuration.CanonicalConfigJsonCodec;

namespace SwitchBoard.Network.Internal.Configuration;

// The protocol selects one closed shape. No dictionary or extension data crosses this boundary.
internal static class ExitOptionsSnapshot
{
    private static CanonicalConfigJsonContext Json => CanonicalConfigJsonContext.Default;

    internal static JsonElement Capture(ExitProtocolOptions value) => value switch
    {
        ShadowsocksExitOptions o => JsonSerializer.SerializeToElement(
            new ShadowsocksFields(o.Cipher, o.Udp, o.Plugin, o.PluginMode, o.PluginHost), Json.ShadowsocksFields),
        TrojanExitOptions o => JsonSerializer.SerializeToElement(
            new TrojanFields(o.Sni, o.Alpn, o.SkipCertVerify, o.Udp, o.Network, o.WsPath, o.WsHost,
                o.GrpcServiceName), Json.TrojanFields),
        VMessExitOptions o => JsonSerializer.SerializeToElement(
            new VMessFields(o.Cipher, o.AlterId, o.Tls, o.ServerName, o.SkipCertVerify, o.Udp, o.Network,
                o.WsPath, o.WsHost, o.GrpcServiceName), Json.VMessFields),
        VLessExitOptions o => JsonSerializer.SerializeToElement(
            new VLessFields(o.Flow, o.Tls, o.ServerName, o.SkipCertVerify, o.Udp, o.Network, o.WsPath, o.WsHost,
                o.GrpcServiceName, o.ClientFingerprint, o.RealityPublicKey, o.RealityShortId), Json.VLessFields),
        Hysteria2ExitOptions o => JsonSerializer.SerializeToElement(
            new Hysteria2Fields(o.Sni, o.Alpn, o.SkipCertVerify, o.Obfs, o.Up, o.Down), Json.Hysteria2Fields),
        WireGuardExitOptions o => JsonSerializer.SerializeToElement(
            new WireGuardFields(
                o.Ip,
                o.PublicKey,
                o.Ipv6,
                o.Mtu,
                o.Reserved,
                o.Udp,
                o.PersistentKeepalive,
                o.RemoteDnsResolve,
                o.Dns,
                o.AllowedIps.Select(static c => c.Value).ToArray()),
            Json.WireGuardFields),
        Socks5ExitOptions o => JsonSerializer.SerializeToElement(
            new Socks5Fields(o.Username, o.Tls, o.SkipCertVerify, o.Udp), Json.Socks5Fields),
        HttpExitOptions o => JsonSerializer.SerializeToElement(
            new HttpFields(o.Username, o.Tls, o.SkipCertVerify, o.Sni), Json.HttpFields),
        TuicExitOptions o => JsonSerializer.SerializeToElement(
            new TuicFields(o.Sni, o.Alpn, o.SkipCertVerify, o.CongestionController, o.UdpRelayMode, o.ReduceRtt), Json.TuicFields),
        _ => throw new InvalidDataException(),
    };

    internal static ExitProtocolOptions Restore(ExitProtocol protocol, JsonElement fields) => protocol switch
    {
        ExitProtocol.Shadowsocks => fields.Deserialize(Json.ShadowsocksFields)?.Restore() ?? throw new JsonException(),
        ExitProtocol.Trojan => fields.Deserialize(Json.TrojanFields)?.Restore() ?? throw new JsonException(),
        ExitProtocol.VMess => fields.Deserialize(Json.VMessFields)?.Restore() ?? throw new JsonException(),
        ExitProtocol.VLess => fields.Deserialize(Json.VLessFields)?.Restore() ?? throw new JsonException(),
        ExitProtocol.Hysteria2 => fields.Deserialize(Json.Hysteria2Fields)?.Restore() ?? throw new JsonException(),
        ExitProtocol.WireGuard => fields.Deserialize(Json.WireGuardFields)?.Restore() ?? throw new JsonException(),
        ExitProtocol.Socks5 => fields.Deserialize(Json.Socks5Fields)?.Restore() ?? throw new JsonException(),
        ExitProtocol.Http => fields.Deserialize(Json.HttpFields)?.Restore() ?? throw new JsonException(),
        ExitProtocol.Tuic => fields.Deserialize(Json.TuicFields)?.Restore() ?? throw new JsonException(),
        _ => throw new InvalidDataException(),
    };
}

internal sealed record ShadowsocksFields(string Cipher, bool Udp, string? Plugin, string? PluginMode,
    string? PluginHost)
{
    internal ShadowsocksExitOptions Restore() =>
        Require(ShadowsocksExitOptions.Create(Cipher, Udp, Plugin, PluginMode, PluginHost));
}

internal sealed record TrojanFields(string? Sni, IReadOnlyList<string> Alpn, bool SkipCertVerify, bool Udp,
    string? Network, string? WsPath, string? WsHost, string? GrpcServiceName)
{
    internal TrojanExitOptions Restore() =>
        Require(TrojanExitOptions.Create(Sni, Alpn, SkipCertVerify, Udp, Network, WsPath, WsHost, GrpcServiceName));
}

internal sealed record VMessFields(string Cipher, int AlterId, bool Tls, string? ServerName, bool SkipCertVerify,
    bool Udp, string? Network, string? WsPath, string? WsHost, string? GrpcServiceName)
{
    internal VMessExitOptions Restore() =>
        Require(VMessExitOptions.Create(Cipher, AlterId, Tls, ServerName, SkipCertVerify, Udp, Network, WsPath,
            WsHost, GrpcServiceName));
}

internal sealed record VLessFields(string? Flow, bool Tls, string? ServerName, bool SkipCertVerify, bool Udp,
    string? Network, string? WsPath, string? WsHost, string? GrpcServiceName, string? ClientFingerprint,
    string? RealityPublicKey, string? RealityShortId)
{
    internal VLessExitOptions Restore() =>
        Require(VLessExitOptions.Create(Flow, Tls, ServerName, SkipCertVerify, Udp, Network, WsPath, WsHost,
            GrpcServiceName, ClientFingerprint, RealityPublicKey, RealityShortId));
}

internal sealed record Hysteria2Fields(string? Sni, IReadOnlyList<string> Alpn, bool SkipCertVerify, string? Obfs,
    string? Up, string? Down)
{
    internal Hysteria2ExitOptions Restore() =>
        Require(Hysteria2ExitOptions.Create(Sni, Alpn, SkipCertVerify, Obfs, Up, Down));
}

internal sealed record WireGuardFields(
    string Ip,
    string PublicKey,
    string? Ipv6,
    int? Mtu,
    IReadOnlyList<byte> Reserved,
    bool Udp,
    int? PersistentKeepalive,
    bool RemoteDnsResolve,
    IReadOnlyList<string> Dns,
    IReadOnlyList<string> AllowedIps)
{
    internal WireGuardExitOptions Restore() =>
        Require(WireGuardExitOptions.Create(
            Ip,
            PublicKey,
            Ipv6,
            Mtu,
            Reserved,
            Udp,
            PersistentKeepalive,
            RemoteDnsResolve,
            Dns,
            AllowedIps.Select(static cidr => Require(NetworkCidr.Create(cidr))).ToArray()));
}

internal sealed record Socks5Fields(string? Username, bool Tls, bool SkipCertVerify, bool Udp)
{
    internal Socks5ExitOptions Restore() =>
        Require(Socks5ExitOptions.Create(Username, Tls, SkipCertVerify, Udp));
}

internal sealed record HttpFields(string? Username, bool Tls, bool SkipCertVerify, string? Sni)
{
    internal HttpExitOptions Restore() =>
        Require(HttpExitOptions.Create(Username, Tls, SkipCertVerify, Sni));
}

internal sealed record TuicFields(string? Sni, IReadOnlyList<string> Alpn, bool SkipCertVerify,
    string? CongestionController, string? UdpRelayMode, bool ReduceRtt)
{
    internal TuicExitOptions Restore() =>
        Require(TuicExitOptions.Create(Sni, Alpn, SkipCertVerify, CongestionController, UdpRelayMode, ReduceRtt));
}
