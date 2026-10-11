using System.Text.Json.Serialization;

namespace SwitchBoard.Network.Mihomo.Payloads;

// The shapes below are mihomo's, verified against v1.19.31. Nothing outside this assembly may see them: the
// translator turns them into domain objects, and unknown fields are ignored so newer engines keep working.

internal sealed class VersionPayload
{
    [JsonPropertyName("version")]
    public string? Version { get; init; }
}

internal sealed class ConfigPayload
{
    [JsonPropertyName("mode")]
    public string? Mode { get; init; }

    [JsonPropertyName("mixed-port")]
    public int MixedPort { get; init; }

    [JsonPropertyName("allow-lan")]
    public bool AllowLan { get; init; }

    [JsonPropertyName("interface-name")]
    public string? InterfaceName { get; init; }

    [JsonPropertyName("ipv6")]
    public bool Ipv6 { get; init; }

    [JsonPropertyName("tun")]
    public TunPayload? Tun { get; init; }
}

internal sealed class TunPayload
{
    [JsonPropertyName("enable")]
    public bool Enable { get; init; }

    [JsonPropertyName("device")]
    public string? Device { get; init; }

    [JsonPropertyName("stack")]
    public string? Stack { get; init; }
}

internal sealed class ProxiesPayload
{
    [JsonPropertyName("proxies")]
    public Dictionary<string, ProxyPayload>? Proxies { get; init; }
}

internal sealed class ProxyPayload
{
    [JsonPropertyName("type")]
    public string? Type { get; init; }

    [JsonPropertyName("now")]
    public string? Now { get; init; }

    /// <summary>Member names. Present only for groups, which is how a group is told apart from a proxy.</summary>
    [JsonPropertyName("all")]
    public List<string>? All { get; init; }
}

internal sealed class SelectProxyPayload
{
    [JsonPropertyName("name")]
    public required string Name { get; init; }
}

[JsonSerializable(typeof(VersionPayload))]
[JsonSerializable(typeof(ConfigPayload))]
[JsonSerializable(typeof(ProxiesPayload))]
[JsonSerializable(typeof(SelectProxyPayload))]
internal sealed partial class MihomoJsonContext : JsonSerializerContext;
