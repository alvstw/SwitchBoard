using System.Text.Json.Serialization;

namespace SwitchBoard.Network.Mihomo.Control;

[JsonSourceGenerationOptions(
    MaxDepth = 8,
    PropertyNameCaseInsensitive = false,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    AllowDuplicateProperties = false,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Skip)]
[JsonSerializable(typeof(VersionResponse))]
[JsonSerializable(typeof(ProxiesResponse))]
[JsonSerializable(typeof(SelectRequest))]
[JsonSerializable(typeof(DelayResponse))]
[JsonSerializable(typeof(ReloadRequest))]
[JsonSerializable(typeof(ConfigsTunResponse))]
internal sealed partial class MihomoControlJsonContext : JsonSerializerContext;

internal sealed record VersionResponse(string? Version, bool? Meta);
internal sealed record ProxiesResponse(Dictionary<string, ProxyEntry?>? Proxies);
internal sealed record ProxyEntry(string? Type, string? Now, string[]? All);
internal sealed record SelectRequest(string Name);
internal sealed record ReloadRequest(string Path);
internal sealed record DelayResponse(int? Delay)
{
    // Never materialize engine diagnostics, even on a successful HTTP response.
    [JsonIgnore]
    public string? Message => null;
}

internal sealed record ConfigsTunResponse(TunDeviceEntry? Tun);
internal sealed record TunDeviceEntry(bool? Enable, string? Device);
