using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using SwitchBoard.Installer.Layout;
using SwitchBoard.Installer.System;
using SwitchBoard.Installer.Tls;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Mihomo;
using SwitchBoard.Release;

namespace SwitchBoard.Installer.Operations;

public sealed record EngineBinaryStateDocument(int SchemaVersion, EngineBinarySource Source,
    string PinnedSha256Hex, string VersionLabel, string BundledVersionAtSet, DateTimeOffset SetAtUtc)
{
    internal static EngineBinaryStateDocument From(EngineBinaryState state) =>
        new(1, state.Source, state.PinnedSha256Hex, state.VersionLabel, state.BundledVersionAtSet, state.SetAtUtc);

    internal EngineBinaryState Validate() => SchemaVersion == 1 && SetAtUtc.Offset == TimeSpan.Zero
        ? InstallerStateStore.Require(EngineBinaryState.Create(Source, PinnedSha256Hex, VersionLabel, BundledVersionAtSet, SetAtUtc))
        : throw new InvalidDataException("Invalid engine state schema or timestamp.");
}

public sealed record InstalledRelease(string Version, BundleArtifactRecord Artifact, EngineBinaryStateDocument Engine)
{
    internal ReleaseVersion ParsedVersion() => InstallerStateStore.Require(ReleaseVersion.Parse(Version));
    internal void Validate()
    {
        var engine = Engine.Validate();
        if (!ParsedVersion().IsPublishable || !MihomoReleaseCatalog.IsSha256Hex(Artifact.EngineBinarySha256Hex) ||
            Artifact.EngineBinarySizeBytes <= 0 || engine.Source == EngineBinarySource.Bundled &&
            engine.PinnedSha256Hex != Artifact.EngineBinarySha256Hex)
        {
            throw new InvalidDataException("Invalid installed release or engine pin.");
        }
    }
}

public sealed record ReleaseState(int SchemaVersion, InstalledRelease Current, InstalledRelease? Previous,
    DateTimeOffset InstalledAtUtc, long? LastManifestSequence = null);

public sealed record LaunchdSlotDigests(string Version, string RootPlistSha256Hex, string DaemonPlistSha256Hex)
{
    internal void Validate()
    {
        var parsed = InstallerStateStore.Require(ReleaseVersion.Parse(Version));
        if (!parsed.IsPublishable || !string.Equals(parsed.ToString(), Version, StringComparison.Ordinal) ||
            !MihomoReleaseCatalog.IsSha256Hex(RootPlistSha256Hex) ||
            !MihomoReleaseCatalog.IsSha256Hex(DaemonPlistSha256Hex))
        {
            throw new InvalidDataException("Invalid launchd slot digests.");
        }
    }
}

public sealed record LaunchdDigests(int SchemaVersion, LaunchdSlotDigests Current, LaunchdSlotDigests? Previous = null)
{
    internal void Validate()
    {
        if (SchemaVersion != 1 || Current is null ||
            string.Equals(Current.Version, Previous?.Version, StringComparison.Ordinal))
        {
            throw new InvalidDataException("Invalid launchd digests.");
        }

        Current.Validate();
        Previous?.Validate();
    }

    internal LaunchdSlotDigests? Find(string version) =>
        string.Equals(Current.Version, version, StringComparison.Ordinal) ? Current :
        string.Equals(Previous?.Version, version, StringComparison.Ordinal) ? Previous : null;
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, MaxDepth = 8,
    AllowDuplicateProperties = false, RespectNullableAnnotations = true, RespectRequiredConstructorParameters = true,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow)]
[JsonSerializable(typeof(ReleaseState))]
[JsonSerializable(typeof(LaunchdDigests))]
[JsonSerializable(typeof(UpdatePolicyDocument))]
[JsonSerializable(typeof(EngineBinaryStateDocument))]
[JsonSerializable(typeof(CaTrustRecord))]
internal sealed partial class InstallerJsonContext : JsonSerializerContext;

internal sealed class InstallerFailure(Error error) : Exception(error.Message)
{
    internal Error Error { get; } = error;
}

public sealed class InstallerStateStore(ISystem system, InstallerLayout layout)
{
    private static InstallerJsonContext Json => InstallerJsonContext.Default;
    internal static T Require<T>(Result<T> result) =>
        result.TryGetValue(out var value) ? value : throw new InstallerFailure(result.Error);

    internal static void Require(UnitResult result)
    {
        if (result.TryGetError(out var error))
        {
            throw new InstallerFailure(error);
        }
    }

    private const int MaxStateBytes = 256 * 1024;

    private T? Read<T>(string path, JsonTypeInfo<T> type) where T : class =>
        system.Exists(path)
            ? JsonSerializer.Deserialize(system.ReadFileBounded(path, MaxStateBytes), type)
                ?? throw new InvalidDataException("Empty installer state.")
            : null;

    private void Write<T>(string path, T value, JsonTypeInfo<T> type)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(value, type);
        if (bytes.Length > MaxStateBytes)
        {
            throw new IOException("Serialized installer state exceeds the permitted size limit.");
        }

        // SECURITY INVARIANT: INV-STATE-LEAST-PRIVILEGE
        // Only update-policy.json and release-state.json carry non-secret metadata needed by the
        // Daemon's update check (0640 root:_switchboard). All other records stay 0600 root:wheel.
        var daemonReadable = path == layout.UpdatePolicyPath || path == layout.ReleaseStatePath;
        system.PlaceFileAtomically(path, bytes, daemonReadable ? Modes.GroupFile : Modes.PrivateFile,
            InstallerLayout.RootUser, daemonReadable ? InstallerLayout.DaemonGroup : InstallerLayout.WheelGroup);
        if (!system.ReadFileBounded(path, MaxStateBytes).AsSpan().SequenceEqual(bytes))
        {
            throw new IOException("Installer state readback failed.");
        }
    }

    public ReleaseState? ReadReleaseState()
    {
        var state = Read(layout.ReleaseStatePath, Json.ReleaseState);
        if (state is not null)
        {
            if (state.SchemaVersion != 1 || state.InstalledAtUtc.Offset != TimeSpan.Zero ||
                state.Current.Version == state.Previous?.Version || state.LastManifestSequence is <= 0)
            {
                throw new InvalidDataException("Invalid release state.");
            }

            state.Current.Validate();
            state.Previous?.Validate();
        }

        return state;
    }

    public EngineBinaryState? ReadEngineBinaryState() =>
        Read(layout.EngineBinaryStatePath, Json.EngineBinaryStateDocument)?.Validate();

    public CaTrustRecord? ReadCaTrustRecord()
    {
        var record = Read(layout.CaTrustRecordPath, Json.CaTrustRecord);
        if (record is not null && (record.SchemaVersion != 1 || record.Policy != "ssl" ||
            record.PolicyString != InstallerLayout.DashboardHost || record.InstalledAtUtc.Offset != TimeSpan.Zero ||
            !MihomoReleaseCatalog.IsSha256Hex(record.CaSha256Hex)))
        {
            throw new InvalidDataException("Invalid scoped CA trust record.");
        }

        return record;
    }

    public UpdatePolicy? ReadUpdatePolicy() => Read(layout.UpdatePolicyPath, Json.UpdatePolicyDocument) is { } policy
        ? Require(policy.ToPolicy()) : null;

    public LaunchdDigests? ReadLaunchdDigests()
    {
        var digests = Read(layout.LaunchdDigestsPath, Json.LaunchdDigests);
        digests?.Validate();
        return digests;
    }

    public void WriteLaunchdDigests(LaunchdDigests digests)
    {
        digests.Validate();
        Write(layout.LaunchdDigestsPath, digests, Json.LaunchdDigests);
    }

    public void DeleteLaunchdDigests() => system.DeleteFileNoFollow(layout.LaunchdDigestsPath);

    public void WriteUpdatePolicy(UpdatePolicy policy) => Write(layout.UpdatePolicyPath,
        new UpdatePolicyDocument(1, policy.Channel, policy.Mode, policy.UpdatedAtUtc, policy.FeedBaseUrl), Json.UpdatePolicyDocument);
    public void WriteCaTrustRecord(CaTrustRecord record) => Write(layout.CaTrustRecordPath, record, Json.CaTrustRecord);
    public void WriteEngineBinaryState(EngineBinaryState state) => Write(layout.EngineBinaryStatePath,
        EngineBinaryStateDocument.From(state), Json.EngineBinaryStateDocument);
    public void WriteReleaseState(ReleaseState state) => Write(layout.ReleaseStatePath, state, Json.ReleaseState);
}
