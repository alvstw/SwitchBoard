using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Configuration;

namespace SwitchBoard.Network.Internal.Configuration;

/// <summary>
/// Single authoritative closed version-one canonical snapshot codec shared by Daemon validation,
/// durable persistence, and privileged supervisor compilation.
/// </summary>
// SECURITY INVARIANT: INV-SECRETS-ISOLATED & INV-ROOT-CLOSED-CONFIG
// Rejects unmapped members, duplicate keys, raw remote provider URLs, non-UUIDv7 IDs, and payloads over 4 MiB.
public static class CanonicalConfigJsonCodec
{
    private static readonly UTF8Encoding Utf8 = new(false, true);

    public static string Serialize(NetworkConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        var json = JsonSerializer.Serialize(
            ConfigSnapshot.Capture(configuration),
            CanonicalConfigJsonContext.Default.ConfigSnapshot);
        CheckSize(json);
        return json;
    }

    public static Result<string> Export(NetworkConfiguration configuration)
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

    public static Result<NetworkConfiguration> Deserialize(
        string canonicalSnapshotJson,
        bool requireCanonicalEncoding = false) =>
        Deserialize(canonicalSnapshotJson, bindSecrets: null, requireCanonicalEncoding, allowLegacyGlobal: false);

    public static Result<NetworkConfiguration> DeserializeStored(
        string canonicalSnapshotJson,
        bool requireCanonicalEncoding = false) =>
        Deserialize(canonicalSnapshotJson, bindSecrets: null, requireCanonicalEncoding, allowLegacyGlobal: true);

    internal static Result<NetworkConfiguration> Deserialize(
        string canonicalSnapshotJson,
        Func<ConfigSnapshot, UnitResult>? bindSecrets,
        bool requireCanonicalEncoding = false,
        bool allowLegacyGlobal = false)
    {
        try
        {
            CheckSize(canonicalSnapshotJson);
            var snapshot = JsonSerializer.Deserialize(
                canonicalSnapshotJson,
                CanonicalConfigJsonContext.Default.ConfigSnapshot);
            if (snapshot is null)
            {
                throw new JsonException();
            }

            if (bindSecrets is not null)
            {
                var bound = bindSecrets(snapshot);
                if (bound.IsFailure)
                {
                    return bound.Error;
                }
            }

            var configuration = snapshot.Restore(allowLegacyGlobal);
            if (requireCanonicalEncoding && !string.Equals(Serialize(configuration), canonicalSnapshotJson, StringComparison.Ordinal))
            {
                return new InvalidValueError("Invalid canonical network configuration snapshot.");
            }

            return configuration;
        }
        catch (InvalidFieldException invalid)
        {
            return requireCanonicalEncoding
                ? new InvalidValueError("Invalid canonical network configuration snapshot.")
                : invalid.Failure;
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException or ArgumentException or OverflowException)
        {
            return new InvalidValueError("Invalid canonical network configuration snapshot.");
        }
    }

    public static IEnumerable<SecretOwnerLookup> EnumerateSecretReferences(NetworkConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);

        foreach (var exit in configuration.Exits)
        {
            if (exit.SecretRef is { } secret)
            {
                yield return new SecretOwnerLookup(secret, SecretOwnerKind.Exit, exit.Id);
            }
        }

        foreach (var provider in configuration.ProxyProviders)
        {
            if (provider.RemoteUrlSecretRef is { } secret)
            {
                yield return new SecretOwnerLookup(secret, SecretOwnerKind.ProxyProvider, provider.Id);
            }
        }

        foreach (var provider in configuration.RuleProviders)
        {
            if (provider.RemoteUrlSecretRef is { } secret)
            {
                yield return new SecretOwnerLookup(secret, SecretOwnerKind.RuleProvider, provider.Id);
            }
        }
    }

    public static IReadOnlySet<Guid> ExtractReferencedSecretIds(string canonicalSnapshotJson)
    {
        var parsed = DeserializeStored(canonicalSnapshotJson, requireCanonicalEncoding: true);
        if (parsed.IsFailure)
        {
            throw new InvalidDataException("Invalid canonical network configuration snapshot.");
        }

        return EnumerateSecretReferences(parsed.Value)
            .Select(static reference => reference.SecretId.Value)
            .ToHashSet();
    }

    internal static Result<NetworkConfiguration> Restore(ConfigSnapshot snapshot) =>
        RestoreCore(snapshot, allowLegacyGlobal: false);

    internal static Result<NetworkConfiguration> RestoreStored(ConfigSnapshot snapshot) =>
        RestoreCore(snapshot, allowLegacyGlobal: true);

    private static Result<NetworkConfiguration> RestoreCore(ConfigSnapshot snapshot, bool allowLegacyGlobal)
    {
        try
        {
            return snapshot.Restore(allowLegacyGlobal);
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

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    GenerationMode = JsonSourceGenerationMode.Metadata,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    RespectRequiredConstructorParameters = true,
    RespectNullableAnnotations = true,
    AllowDuplicateProperties = false,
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
internal sealed partial class CanonicalConfigJsonContext : JsonSerializerContext;
