using System.Text.Json;
using System.Text.Json.Serialization;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Configuration;

namespace SwitchBoard.Network.Persistence;

public static class NetworkConfigSnapshotCodec
{
    public static string Serialize(NetworkConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        var json = JsonSerializer.Serialize(ConfigSnapshot.Capture(configuration), NetworkJson.Default.ConfigSnapshot);
        CheckSize(json);
        return json;
    }

    public static Result<NetworkConfiguration> Deserialize(string canonicalSnapshotJson)
    {
        try
        {
            CheckSize(canonicalSnapshotJson);
            var snapshot = JsonSerializer.Deserialize(canonicalSnapshotJson, NetworkJson.Default.ConfigSnapshot);
            var config = snapshot?.Restore() ?? throw new JsonException();
            // Only the closed, canonical projection is eligible for retention or promotion.
            if (Serialize(config) == canonicalSnapshotJson)
            {
                return config;
            }
        }
        catch (Exception e) when (e is JsonException or InvalidDataException or ArgumentException or OverflowException)
        {
            // Do not return input, validator messages, or JSON paths from untrusted snapshots.
        }
        return new InvalidValueError("Invalid canonical network configuration snapshot.");
    }

    public static IReadOnlySet<Guid> ExtractReferencedSecretIds(string canonicalSnapshotJson) =>
        References(StoredValue.Require(Deserialize(canonicalSnapshotJson))).Select(r => r.SecretId).ToHashSet();

    internal static IEnumerable<(Guid SecretId, SecretOwnerKind Kind, Guid OwnerId)> References(NetworkConfiguration config)
    {
        foreach (var exit in config.Exits)
        {
            if (exit.SecretRef is { } secret)
            {
                yield return (secret.Value, SecretOwnerKind.Exit, exit.Id);
            }
        }
        foreach (var proxy in config.ProxyProviders)
        {
            if (proxy.RemoteUrlSecretRef is { } secret)
            {
                yield return (secret.Value, SecretOwnerKind.ProxyProvider, proxy.Id);
            }
        }
        foreach (var rule in config.RuleProviders)
        {
            if (rule.RemoteUrlSecretRef is { } secret)
            {
                yield return (secret.Value, SecretOwnerKind.RuleProvider, rule.Id);
            }
        }
    }

    private static void CheckSize(string json)
    {
        if (string.IsNullOrEmpty(json) || StoredValue.Utf8.GetByteCount(json) > NetworkLimits.MaxCompiledConfigBytes)
        {
            throw new InvalidDataException();
        }
    }
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    GenerationMode = JsonSourceGenerationMode.Metadata, UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    RespectRequiredConstructorParameters = true, RespectNullableAnnotations = true, AllowDuplicateProperties = false,
    MaxDepth = 32)]
[JsonSerializable(typeof(ConfigSnapshot))]
[JsonSerializable(typeof(string[]))]
[JsonSerializable(typeof(ShadowsocksFields))]
[JsonSerializable(typeof(TrojanFields))]
[JsonSerializable(typeof(VMessFields))]
[JsonSerializable(typeof(VLessFields))]
[JsonSerializable(typeof(Hysteria2Fields))]
[JsonSerializable(typeof(WireGuardFields))]
[JsonSerializable(typeof(Socks5Fields))]
[JsonSerializable(typeof(HttpFields))]
[JsonSerializable(typeof(TuicFields))]
internal sealed partial class NetworkJson : JsonSerializerContext;
