using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Configuration;

namespace SwitchBoard.Network.Application.Configuration;

/// <summary>Closed version-one snapshot shared by export, candidate validation and durable revisions.</summary>
public static class CanonicalConfigJsonCodec
{
    private static readonly UTF8Encoding Utf8 = new(false, true);

    public static string Serialize(NetworkConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        var json = JsonSerializer.Serialize(ConfigSnapshot.Capture(configuration), CanonicalJson.Default.ConfigSnapshot);
        CheckSize(json);
        return json;
    }

    internal static Result<string> Export(NetworkConfiguration configuration)
    {
        try
        {
            return Serialize(configuration);
        }
        catch (Exception ex) when (ex is InvalidDataException or JsonException or ArgumentException)
        {
            return new InvalidValueError("Configuration cannot be represented as a bounded secret-free snapshot.");
        }
    }

    public static Result<NetworkConfiguration> Deserialize(string canonicalSnapshotJson) =>
        Deserialize(canonicalSnapshotJson, null);

    internal static Result<NetworkConfiguration> Deserialize(string canonicalSnapshotJson,
        Func<ConfigSnapshot, UnitResult>? bindSecrets)
    {
        try
        {
            CheckSize(canonicalSnapshotJson);
            var snapshot = JsonSerializer.Deserialize(canonicalSnapshotJson, CanonicalJson.Default.ConfigSnapshot);
            if (snapshot is null) throw new JsonException();
            if (bindSecrets is not null)
            {
                var bound = bindSecrets(snapshot);
                if (bound.IsFailure) return bound.Error;
            }
            return snapshot.Restore();
        }
        catch (InvalidFieldException invalid)
        {
            return invalid.Failure;
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException or ArgumentException or OverflowException)
        {
            return new InvalidValueError("Invalid canonical network configuration snapshot.");
        }
    }

    private static void CheckSize(string json)
    {
        if (string.IsNullOrEmpty(json) || Utf8.GetByteCount(json) > NetworkLimits.MaxCompiledConfigBytes)
        {
            throw new InvalidDataException();
        }
    }

    internal static Guid Id(Guid value) =>
        value.Version == 7 && (value.Variant & 12) == 8 ? value : throw new InvalidDataException();

    // Stop constructing the enclosing value at the first invalid field and return its typed error.
    internal static T Require<T>(Result<T> result) =>
        result.IsSuccess ? result.Value : throw new InvalidFieldException(result.Error);

    private sealed class InvalidFieldException(Error failure) : Exception
    {
        internal Error Failure { get; } = failure;
    }
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    GenerationMode = JsonSourceGenerationMode.Metadata, UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    RespectRequiredConstructorParameters = true, RespectNullableAnnotations = true, AllowDuplicateProperties = false,
    MaxDepth = 32)]
[JsonSerializable(typeof(ConfigSnapshot))]
[JsonSerializable(typeof(ShadowsocksFields))]
[JsonSerializable(typeof(TrojanFields))]
[JsonSerializable(typeof(VMessFields))]
[JsonSerializable(typeof(VLessFields))]
[JsonSerializable(typeof(Hysteria2Fields))]
[JsonSerializable(typeof(WireGuardFields))]
[JsonSerializable(typeof(Socks5Fields))]
[JsonSerializable(typeof(HttpFields))]
[JsonSerializable(typeof(TuicFields))]
internal sealed partial class CanonicalJson : JsonSerializerContext;
