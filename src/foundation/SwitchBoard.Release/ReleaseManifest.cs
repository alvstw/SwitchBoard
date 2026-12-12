using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using System.Text.Unicode;
using SwitchBoard.Kernel;

namespace SwitchBoard.Release;

public sealed record ReleaseArtifactRecord(
    string RuntimeIdentifier,
    string ZipFileName,
    long ZipSizeBytes,
    string ZipSha256Hex,
    string InstallerBinarySha256Hex,
    string RootBinarySha256Hex,
    string DaemonBinarySha256Hex,
    string CliBinarySha256Hex,
    string EngineVersion,
    string EngineArchiveSha256Hex,
    string EngineBinarySha256Hex,
    long EngineBinarySizeBytes,
    string? DownloadUrl = null);

public sealed record ReleaseManifestDocument(
    int SchemaVersion,
    string Version,
    ReleaseChannel Channel,
    string OldestUpgradable,
    DateTimeOffset PublishedAtUtc,
    IReadOnlyList<ReleaseArtifactRecord> Artifacts,
    string? ReleaseNotesSummary = null,
    long? ManifestSequence = null,
    DateTimeOffset? ExpiresAtUtc = null);

public sealed record ReleaseSignatureDocument(int SchemaVersion, string Algorithm, string KeyId, string SignatureBase64);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    WriteIndented = false,
    MaxDepth = 8,
    AllowDuplicateProperties = false,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    RespectRequiredConstructorParameters = true,
    RespectNullableAnnotations = true,
    Converters = new[] { typeof(ReleaseUtcConverter) })]
[JsonSerializable(typeof(ReleaseArtifactRecord))]
[JsonSerializable(typeof(ReleaseManifestDocument))]
[JsonSerializable(typeof(ReleaseSignatureDocument))]
[JsonSerializable(typeof(UpdatePolicyDocument))]
public sealed partial class ReleaseJsonContext : JsonSerializerContext;

internal sealed class ReleaseUtcConverter : JsonConverter<DateTimeOffset>
{
    public override DateTimeOffset Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        // An unspecified offset would let the machine's time zone decide the instant.
        if (reader.TokenType != JsonTokenType.String || reader.GetString() is not { } text ||
            !(text.EndsWith('Z') || text.EndsWith("+00:00", StringComparison.Ordinal)) ||
            !reader.TryGetDateTimeOffset(out var timestamp))
        {
            throw new JsonException("A UTC timestamp is required.");
        }

        return timestamp;
    }

    public override void Write(Utf8JsonWriter writer, DateTimeOffset value, JsonSerializerOptions options) =>
        writer.WriteStringValue(value.ToUniversalTime());
}

internal static class ReleaseJson
{
    internal static bool TryRead<T>(ReadOnlySpan<byte> bytes, JsonTypeInfo<T> typeInfo, [NotNullWhen(true)] out T? value)
        where T : class
    {
        value = null;
        if (!Utf8.IsValid(bytes))
        {
            return false;
        }

        try
        {
            // Compare decoded names within each object, including names written with Unicode escapes.
            var reader = new Utf8JsonReader(bytes, new JsonReaderOptions { MaxDepth = typeInfo.Options.MaxDepth });
            var objects = new Stack<HashSet<string>>();
            while (reader.Read())
            {
                switch (reader.TokenType)
                {
                    case JsonTokenType.StartObject:
                        objects.Push(new HashSet<string>(StringComparer.Ordinal));
                        break;
                    case JsonTokenType.EndObject:
                        objects.Pop();
                        break;
                    case JsonTokenType.PropertyName:
                        if (!objects.Peek().Add(reader.GetString()!))
                        {
                            return false;
                        }

                        break;
                }
            }

            value = JsonSerializer.Deserialize(bytes, typeInfo);
            return value is not null;
        }
        catch (JsonException)
        {
            return false;
        }
        catch (InvalidOperationException)
        {
            // Reading an escaped, unpaired surrogate can fail while decoding a property name.
            return false;
        }
    }
}

/// <summary>Structural validation only. Use ReleaseSignatureVerifier to authenticate a published manifest.</summary>
public sealed class ReleaseManifest
{
    internal const int MaxBytes = 256 * 1024;

    private ReleaseManifest(ReleaseManifestDocument document, ReleaseVersion version, ReleaseVersion oldestUpgradable)
    {
        Document = document with { Artifacts = Array.AsReadOnly(document.Artifacts.ToArray()) };
        Version = version;
        OldestUpgradable = oldestUpgradable;
    }

    public ReleaseManifestDocument Document { get; }
    public int SchemaVersion => Document.SchemaVersion;
    public ReleaseVersion Version { get; }
    public ReleaseChannel Channel => Document.Channel;
    public ReleaseVersion OldestUpgradable { get; }
    public DateTimeOffset PublishedAtUtc => Document.PublishedAtUtc;
    public IReadOnlyList<ReleaseArtifactRecord> Artifacts => Document.Artifacts;
    public string? ReleaseNotesSummary => Document.ReleaseNotesSummary;
    public long? ManifestSequence => Document.ManifestSequence;
    public DateTimeOffset? ExpiresAtUtc => Document.ExpiresAtUtc;

    public static Result<ReleaseManifest> Create(ReadOnlySpan<byte> manifestUtf8Bytes) => ParseAndValidate(manifestUtf8Bytes);

    public static Result<ReleaseManifest> ParseAndValidate(ReadOnlySpan<byte> manifestUtf8Bytes)
    {
        if (manifestUtf8Bytes.Length is 0 or > MaxBytes)
        {
            return new InvalidValueError("The release manifest must contain 1 to 262144 bytes.");
        }

        if (!ReleaseJson.TryRead(manifestUtf8Bytes, ReleaseJsonContext.Default.ReleaseManifestDocument, out var document) ||
            document.SchemaVersion != 1)
        {
            return new InvalidValueError("Expected a valid schema version 1 release manifest.");
        }

        if (!ReleaseVersion.Parse(document.Version).TryGetValue(out var version) || !version.IsPublishable ||
            document.Channel != version.NaturalChannel)
        {
            return new InvalidValueError("The release version must be publishable and match its channel.");
        }

        if (!ReleaseVersion.Parse(document.OldestUpgradable).TryGetValue(out var oldest) ||
            !oldest.IsPublishable || oldest > version)
        {
            return new InvalidValueError("The oldest upgradable release must be a published version no later than the target.");
        }

        if (document.ManifestSequence is <= 0)
        {
            return new InvalidValueError("The manifest sequence must be positive when specified.");
        }

        if (document.ExpiresAtUtc is { } expiresAtUtc && expiresAtUtc <= document.PublishedAtUtc)
        {
            return new InvalidValueError("The manifest expiration must be later than its publication timestamp.");
        }

        if (document.Artifacts is not { Count: 1 or 2 })
        {
            return new InvalidValueError("The manifest must list one or two release artifacts.");
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var artifact in document.Artifacts)
        {
            if (artifact is null || artifact.RuntimeIdentifier is not ("osx-arm64" or "osx-x64") ||
                !seen.Add(artifact.RuntimeIdentifier))
            {
                return new InvalidValueError("Each artifact must name a distinct supported runtime.");
            }

            if (artifact.ZipFileName != $"switchboard-{version}-{artifact.RuntimeIdentifier}.zip" ||
                artifact.ZipSizeBytes <= 0 || artifact.EngineBinarySizeBytes <= 0 ||
                !ReleaseFields.IsVersionLabel(artifact.EngineVersion))
            {
                return new InvalidValueError("The artifact file name, byte sizes or engine version are invalid.");
            }

            // SECURITY INVARIANT: INV-ENGINE-PINNED. The archive and extracted binary have independent pins.
            if (!ReleaseFields.IsSha256(artifact.ZipSha256Hex) ||
                !ReleaseFields.IsSha256(artifact.InstallerBinarySha256Hex) ||
                !ReleaseFields.IsSha256(artifact.RootBinarySha256Hex) ||
                !ReleaseFields.IsSha256(artifact.DaemonBinarySha256Hex) ||
                !ReleaseFields.IsSha256(artifact.CliBinarySha256Hex) ||
                !ReleaseFields.IsSha256(artifact.EngineArchiveSha256Hex) ||
                !ReleaseFields.IsSha256(artifact.EngineBinarySha256Hex))
            {
                return new InvalidValueError("Every artifact digest must contain 64 lowercase hexadecimal digits.");
            }
            if (artifact.DownloadUrl is not null && !IsAllowedGitHubReleaseDownloadUrl(artifact.DownloadUrl, version, artifact.ZipFileName))
            {
                return new InvalidValueError("The artifact download URL must be a clean HTTPS GitHub release download URL matching the version and zip file name.");
            }
        }

        return new ReleaseManifest(document, version, oldest);
    }

    // SECURITY INVARIANT: INV-SIGNED-RELEASES. Reject expired channel manifests, sequence rollbacks, and unapproved download origins.
    public UnitResult ValidateChannelFreshness(
        DateTimeOffset nowUtc,
        long? lastObservedSequence = null,
        string? requiredDownloadUrlPrefix = null)
    {
        if (ExpiresAtUtc is { } expiresAtUtc && nowUtc >= expiresAtUtc)
        {
            return new SecurityViolationError("The signed channel manifest has expired.");
        }

        if (lastObservedSequence is { } previousSequence)
        {
            if (ManifestSequence is null || ManifestSequence.Value < previousSequence)
            {
                return new SecurityViolationError("The channel manifest sequence moved backwards.");
            }
        }

        if (requiredDownloadUrlPrefix is not null)
        {
            foreach (var artifact in Artifacts)
            {
                if (artifact.DownloadUrl is null ||
                    !artifact.DownloadUrl.StartsWith(requiredDownloadUrlPrefix, StringComparison.Ordinal))
                {
                    return new SecurityViolationError("The manifest artifact download URL does not match the pinned release origin.");
                }
            }
        }

        return UnitResult.Success();
    }

    private static bool IsAllowedGitHubReleaseDownloadUrl(string rawUrl, ReleaseVersion version, string expectedZipFileName)
    {
        if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out var uri) ||
            uri.Scheme != Uri.UriSchemeHttps ||
            !uri.IsDefaultPort ||
            !string.IsNullOrEmpty(uri.UserInfo) ||
            !string.IsNullOrEmpty(uri.Query) ||
            !string.IsNullOrEmpty(uri.Fragment) ||
            !string.Equals(uri.Host, "github.com", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var expectedSuffix = $"/releases/download/v{version}/{expectedZipFileName}";
        return uri.AbsolutePath.EndsWith(expectedSuffix, StringComparison.Ordinal) &&
               uri.AbsolutePath.Count(c => c == '/') == 6;
    }

    public bool TryGetArtifact(string rid, [NotNullWhen(true)] out ReleaseArtifactRecord? artifact)
    {
        artifact = Artifacts.FirstOrDefault(item => item.RuntimeIdentifier == rid);
        return artifact is not null;
    }
}
