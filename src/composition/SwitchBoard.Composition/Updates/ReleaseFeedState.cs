using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using System.Text.Unicode;
using SwitchBoard.Kernel;
using SwitchBoard.Release;

namespace SwitchBoard.Composition.Updates;

internal sealed record ReleaseFeedState(UpdatePolicy Policy, ReleaseVersion? Installed = null,
    long? LastManifestSequence = null, Error? Error = null)
{
    private const int MaxFileBytes = 256 * 1024;

    internal static ReleaseFeedState Read(string directory, DateTimeOffset now)
    {
        var policy = UpdatePolicy.CreateDefault(now);
        try
        {
            var document = ReadOptional(Path.Combine(directory, "update-policy.json"),
                ReleaseJsonContext.Default.UpdatePolicyDocument);
            if (document is not null)
            {
                var parsed = document.ToPolicy();
                if (parsed.IsFailure)
                {
                    return new(policy, Error: new ValidationFailedError(parsed.Error.Message));
                }

                policy = parsed.Value;
            }

            var state = ReadOptional(Path.Combine(directory, "release-state.json"),
                FeedStateJsonContext.Default.ReleaseStateDocument);
            if (state is null)
            {
                return new(policy);
            }

            // Installer writes current.version. A flat currentVersion must never compete with that slot.
            if (state.SchemaVersion != 1 || state.LastManifestSequence is <= 0 ||
                (state.Current is not null && state.CurrentVersion is not null) ||
                !ReleaseVersion.Parse(state.Current?.Version ?? state.CurrentVersion).TryGetValue(out var version))
            {
                return new(policy, Error: new ValidationFailedError("The installed release state is invalid."));
            }

            return new(policy, version, state.LastManifestSequence);
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException)
        {
            return new(policy, Error: new ValidationFailedError("The update policy or release state is invalid or exceeds 256 KiB."));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new(policy, Error: new UnavailableError("Cannot read the update policy or installed release state."));
        }
    }

    private static T? ReadOptional<T>(string path, JsonTypeInfo<T> type) where T : class
    {
        try
        {
            if (File.ResolveLinkTarget(path, returnFinalTarget: false) is not null)
            {
                throw new InvalidDataException();
            }

            using var file = File.OpenRead(path);
            var length = file.Length;
            if (length is <= 0 or > MaxFileBytes)
            {
                throw new InvalidDataException();
            }

            var bytes = new byte[(int)length];
            file.ReadExactly(bytes);
            if (file.Length != length || !Utf8.IsValid(bytes))
            {
                throw new InvalidDataException();
            }

            return JsonSerializer.Deserialize(bytes, type) ?? throw new JsonException();
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return null;
        }
    }
}

// Project only the installer's identity and rollback floor. No installer assembly crosses into the daemon.
internal sealed record ReleaseStateDocument(int SchemaVersion = 1, string? CurrentVersion = null,
    ReleaseStateSlot? Current = null, long? LastManifestSequence = null, JsonElement Previous = default,
    JsonElement InstalledAtUtc = default);

internal sealed record ReleaseStateSlot(string Version, JsonElement Artifact = default, JsonElement Engine = default);

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, MaxDepth = 8,
    AllowDuplicateProperties = false, UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    RespectRequiredConstructorParameters = true, RespectNullableAnnotations = true)]
[JsonSerializable(typeof(ReleaseStateDocument))]
internal sealed partial class FeedStateJsonContext : JsonSerializerContext;
