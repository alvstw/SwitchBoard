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

public sealed record ReleaseSlotProvenance(
    string Version,
    int RootDevice,
    ulong RootInode,
    string? RootPlistSha256Hex,
    string? DaemonPlistSha256Hex,
    IReadOnlyList<string>? TrackedOverrideSha256s = null)
{
    internal DirectoryIdentity RootIdentity => new(RootDevice, RootInode);
    internal bool HasCompletePlistDigests => RootPlistSha256Hex is not null && DaemonPlistSha256Hex is not null;

    internal void Validate()
    {
        var parsed = InstallerStateStore.Require(ReleaseVersion.Parse(Version));
        var rootValid = RootPlistSha256Hex is null || MihomoReleaseCatalog.IsSha256Hex(RootPlistSha256Hex);
        var daemonValid = DaemonPlistSha256Hex is null || MihomoReleaseCatalog.IsSha256Hex(DaemonPlistSha256Hex);
        if (!parsed.IsPublishable || !string.Equals(parsed.ToString(), Version, StringComparison.Ordinal) ||
            RootInode == 0 || !rootValid || !daemonValid)
        {
            throw new InvalidDataException("Invalid release slot provenance.");
        }

        if (TrackedOverrideSha256s is not null)
        {
            if (TrackedOverrideSha256s.Count > 16)
            {
                throw new InvalidDataException("Too many tracked engine override digests.");
            }

            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var sha in TrackedOverrideSha256s)
            {
                if (!MihomoReleaseCatalog.IsSha256Hex(sha) || !seen.Add(sha))
                {
                    throw new InvalidDataException("Invalid tracked engine override digest.");
                }
            }
        }
    }
}

public sealed record PendingPlistRegeneration(
    string Version,
    string? ExpectedRootPlistSha256Hex,
    string? ExpectedDaemonPlistSha256Hex,
    bool RootWasAbsent = false,
    bool DaemonWasAbsent = false,
    int? RootPlistDevice = null,
    ulong? RootPlistInode = null,
    int? DaemonPlistDevice = null,
    ulong? DaemonPlistInode = null)
{
    internal FileIdentity? ExpectedRootFileIdentity =>
        RootPlistDevice is { } dev && RootPlistInode is { } ino ? new(dev, ino) : null;

    internal FileIdentity? ExpectedDaemonFileIdentity =>
        DaemonPlistDevice is { } dev && DaemonPlistInode is { } ino ? new(dev, ino) : null;

    internal void Validate()
    {
        var parsed = InstallerStateStore.Require(ReleaseVersion.Parse(Version));
        var rootValid = ExpectedRootPlistSha256Hex is null || MihomoReleaseCatalog.IsSha256Hex(ExpectedRootPlistSha256Hex);
        var daemonValid = ExpectedDaemonPlistSha256Hex is null || MihomoReleaseCatalog.IsSha256Hex(ExpectedDaemonPlistSha256Hex);
        var rootIdConsistent = (RootPlistDevice is null) == (RootPlistInode is null) &&
            (RootPlistInode is null || RootPlistInode.Value > 0) &&
            (RootWasAbsent == (RootPlistDevice is not null));
        var daemonIdConsistent = (DaemonPlistDevice is null) == (DaemonPlistInode is null) &&
            (DaemonPlistInode is null || DaemonPlistInode.Value > 0) &&
            (DaemonWasAbsent == (DaemonPlistDevice is not null));
        if (!parsed.IsPublishable || !string.Equals(parsed.ToString(), Version, StringComparison.Ordinal) ||
            !rootValid || !daemonValid || !rootIdConsistent || !daemonIdConsistent ||
            (ExpectedRootPlistSha256Hex is null && ExpectedDaemonPlistSha256Hex is null) ||
            (RootWasAbsent && ExpectedRootPlistSha256Hex is null) ||
            (DaemonWasAbsent && ExpectedDaemonPlistSha256Hex is null))
        {
            throw new InvalidDataException("Invalid pending plist regeneration record.");
        }
    }
}

public sealed record PendingEngineOverride(
    string Version,
    string Sha256Hex,
    int Device,
    ulong Inode)
{
    internal FileIdentity FileIdentity => new(Device, Inode);

    internal void Validate()
    {
        var parsed = InstallerStateStore.Require(ReleaseVersion.Parse(Version));
        if (!parsed.IsPublishable || !string.Equals(parsed.ToString(), Version, StringComparison.Ordinal) ||
            !MihomoReleaseCatalog.IsSha256Hex(Sha256Hex) || Inode == 0)
        {
            throw new InvalidDataException("Invalid pending engine override record.");
        }
    }
}

public sealed record ReleaseProvenance(
    int SchemaVersion,
    ReleaseSlotProvenance Current,
    ReleaseSlotProvenance? Previous,
    string? AbsentPreviousVersion = null,
    PendingPlistRegeneration? PendingRegeneration = null,
    PendingEngineOverride? PendingOverride = null)
{
    internal void Validate()
    {
        if (SchemaVersion != 1 || Current is null ||
            string.Equals(Current.Version, Previous?.Version, StringComparison.Ordinal))
        {
            throw new InvalidDataException("Invalid release provenance.");
        }

        Current.Validate();
        Previous?.Validate();

        if (AbsentPreviousVersion is not null)
        {
            if (Previous is not null || string.Equals(Current.Version, AbsentPreviousVersion, StringComparison.Ordinal))
            {
                throw new InvalidDataException("Invalid absent previous provenance slot.");
            }

            var parsed = InstallerStateStore.Require(ReleaseVersion.Parse(AbsentPreviousVersion));
            if (!parsed.IsPublishable || !string.Equals(parsed.ToString(), AbsentPreviousVersion, StringComparison.Ordinal))
            {
                throw new InvalidDataException("Invalid absent previous release version.");
            }
        }

        if (PendingRegeneration is not null)
        {
            PendingRegeneration.Validate();
            if (!string.Equals(PendingRegeneration.Version, Current.Version, StringComparison.Ordinal) &&
                !string.Equals(PendingRegeneration.Version, Previous?.Version, StringComparison.Ordinal))
            {
                throw new InvalidDataException("Pending plist regeneration does not match any provenance slot.");
            }
        }

        if (PendingOverride is not null)
        {
            PendingOverride.Validate();
            if (!string.Equals(PendingOverride.Version, Current.Version, StringComparison.Ordinal) &&
                !string.Equals(PendingOverride.Version, Previous?.Version, StringComparison.Ordinal))
            {
                throw new InvalidDataException("Pending engine override does not match any provenance slot.");
            }
        }
    }
}

public sealed record RetiredReleaseRecord(
    string Version,
    int RootDevice,
    ulong RootInode,
    IReadOnlyList<RecordedAllowedFile> AllowedFiles,
    bool RequireSignedCorePayload = false)
{
    internal ReleaseVersion ParsedVersion() => InstallerStateStore.Require(ReleaseVersion.Parse(Version));
    internal DirectoryIdentity RootIdentity => new(RootDevice, RootInode);

    internal void Validate()
    {
        if (RootInode == 0 || !ParsedVersion().IsPublishable ||
            !string.Equals(ParsedVersion().ToString(), Version, StringComparison.Ordinal) ||
            AllowedFiles is not { Count: > 0 and <= 512 })
        {
            throw new InvalidDataException("Invalid retired release record.");
        }

        StagingJournal.ValidateAllowedFileList(AllowedFiles);
    }
}

public sealed record StagingJournal(
    int SchemaVersion,
    string Version,
    int RootDevice,
    ulong RootInode,
    IReadOnlyList<RecordedAllowedFile> AllowedFiles,
    DateTimeOffset StartedAtUtc,
    bool RequireSignedCorePayload = false,
    string? StagingName = null,
    string? QuarantineName = null,
    IReadOnlyList<RecordedDirectoryEntry>? ValidatedDirectories = null,
    IReadOnlyList<RecordedFileEntry>? ValidatedFiles = null,
    RetiredReleaseRecord? PendingRetirement = null,
    ReleaseProvenance? PendingProvenance = null,
    string? RegeneratedPlistsForVersion = null,
    IReadOnlyList<RecordedDirectoryEntry>? AllowedDirectories = null)
{
    internal ReleaseVersion ParsedVersion() => InstallerStateStore.Require(ReleaseVersion.Parse(Version));
    internal DirectoryIdentity RootIdentity => new(RootDevice, RootInode);
    internal PinnedReleaseInventory? PinnedInventory =>
        ValidatedDirectories is not null && ValidatedFiles is not null
            ? new(ValidatedDirectories, ValidatedFiles)
            : null;

    internal void Validate()
    {
        var validFileCount = AllowedDirectories is not null
            ? AllowedFiles is { Count: >= 0 and <= 512 }
            : AllowedFiles is { Count: > 0 and <= 512 };
        if (SchemaVersion != 1 || StartedAtUtc.Offset != TimeSpan.Zero || RootInode == 0 ||
            !ParsedVersion().IsPublishable ||
            !string.Equals(ParsedVersion().ToString(), Version, StringComparison.Ordinal) ||
            !validFileCount)
        {
            throw new InvalidDataException("Invalid staging journal.");
        }

        if (RegeneratedPlistsForVersion is not null)
        {
            var parsedRegen = InstallerStateStore.Require(ReleaseVersion.Parse(RegeneratedPlistsForVersion));
            if (PendingProvenance is null ||
                !parsedRegen.IsPublishable ||
                !string.Equals(parsedRegen.ToString(), RegeneratedPlistsForVersion, StringComparison.Ordinal) ||
                !string.Equals(RegeneratedPlistsForVersion, PendingProvenance.Current.Version, StringComparison.Ordinal))
            {
                throw new InvalidDataException("Invalid regenerated plist transition state in staging journal.");
            }
        }

        if (StagingName is not null && !IsValidStagingName(StagingName))
        {
            throw new InvalidDataException("Invalid staging directory name.");
        }

        var explicitAllowedDirs = AllowedDirectories is not null
            ? ReconstructAndValidateDirectoryEntries(AllowedDirectories, "staging allowed directory inventory", allowTempInstallDirs: false).Directories
            : null;
        var requireExplicitFileIdentities = AllowedDirectories is not null && StagingName is not null;
        var (allowedDirs, allowedFileDigests) = ValidateAllowedFileList(AllowedFiles, explicitAllowedDirs, requireExplicitFileIdentities);

        if (QuarantineName is null)
        {
            if (ValidatedDirectories is not null || ValidatedFiles is not null)
            {
                throw new InvalidDataException("Invalid staging journal quarantine inventory.");
            }
        }
        else
        {
            if (!IsValidQuarantineName(QuarantineName) ||
                ValidatedDirectories is null or { Count: > 16_384 } ||
                ValidatedFiles is null or { Count: > 512 })
            {
                throw new InvalidDataException("Invalid staging quarantine record.");
            }

            var (validatedDirMap, tempDirs) = ReconstructAndValidateDirectoryEntries(
                ValidatedDirectories,
                "staging quarantine directory inventory",
                allowTempInstallDirs: StagingName is not null);
            foreach (var (path, dirId) in validatedDirMap)
            {
                if (tempDirs.Contains(path))
                {
                    continue;
                }

                if (!allowedDirs.TryGetValue(path, out var expectedDirId) ||
                    (expectedDirId is { } expectedId && dirId != expectedId))
                {
                    throw new InvalidDataException("Invalid or unallowed staging quarantine directory inventory entry.");
                }
            }

            var seenFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var file in ValidatedFiles)
            {
                if (file is null || file.Inode == 0 || file.Size < 0 ||
                    !MihomoReleaseCatalog.IsSha256Hex(file.Sha256Hex) ||
                    !IsValidRecordedValidatedFilePath(file.RelativePath) || !seenFiles.Add(file.RelativePath))
                {
                    throw new InvalidDataException("Invalid staging quarantine file inventory.");
                }

                if (!IsTempInstallRelativePath(file.RelativePath, allowedDirs))
                {
                    if (!allowedFileDigests.TryGetValue(file.RelativePath, out var allowed) ||
                        !string.Equals(file.Sha256Hex, allowed.Sha256Hex, StringComparison.Ordinal) ||
                        (allowed.ExpectedFileIdentity is { } expectedFileId &&
                         new FileIdentity(file.Device, file.Inode) != expectedFileId))
                    {
                        throw new InvalidDataException("Staging quarantine file inventory does not match the recorded allowlist.");
                    }
                }
            }
        }

        PendingRetirement?.Validate();
        PendingProvenance?.Validate();
    }

    private static (Dictionary<string, DirectoryIdentity> Directories, HashSet<string> TempDirs) ReconstructAndValidateDirectoryEntries(
        IReadOnlyList<RecordedDirectoryEntry> entries,
        string label,
        bool allowTempInstallDirs)
    {
        if (entries.Count > 16_384)
        {
            throw new InvalidDataException($"Invalid {label}.");
        }

        var seenDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var result = new Dictionary<string, DirectoryIdentity>(entries.Count, StringComparer.Ordinal);
        var tempDirs = new HashSet<string>(StringComparer.Ordinal);
        var reconstructedPaths = new string[entries.Count];
        var isTempEntry = new bool[entries.Count];
        var depths = new int[entries.Count];
        for (var i = 0; i < entries.Count; i++)
        {
            var dir = entries[i];
            if (dir is null || dir.Inode == 0 || dir.Name.Length > 255)
            {
                throw new InvalidDataException($"Invalid {label}.");
            }

            var isTempDir = allowTempInstallDirs && IsTempInstallDirName(dir.Name);
            if (!isTempDir && !IsValidDirectorySegment(dir.Name))
            {
                throw new InvalidDataException($"Invalid {label}.");
            }

            string path;
            int depth;
            if (dir.ParentIndex == -1)
            {
                if (!isTempDir && dir.Name is not ("bin" or "engine" or "launchd" or "dashboard"))
                {
                    throw new InvalidDataException($"Invalid root entry in {label}.");
                }

                path = dir.Name;
                depth = 0;
            }
            else
            {
                if (dir.ParentIndex < 0 || dir.ParentIndex >= i || isTempEntry[dir.ParentIndex])
                {
                    throw new InvalidDataException($"Invalid parent reference in {label}.");
                }

                var parentPath = reconstructedPaths[dir.ParentIndex];
                if (parentPath != "dashboard" && !parentPath.StartsWith("dashboard/", StringComparison.Ordinal))
                {
                    throw new InvalidDataException("Invalid nested directory outside dashboard.");
                }

                const int maxOrdinaryPathLength = 4096;
                const int tempInstallDirNameLength = 45;
                var maxPathLength = isTempDir ? maxOrdinaryPathLength + 1 + tempInstallDirNameLength : maxOrdinaryPathLength;
                depth = depths[dir.ParentIndex] + 1;
                if (depth > 60 || parentPath.Length + 1 + dir.Name.Length > maxPathLength)
                {
                    throw new InvalidDataException($"Entry in {label} exceeds maximum depth or path length.");
                }

                path = parentPath + "/" + dir.Name;
            }

            if (!seenDirs.Add(path))
            {
                throw new InvalidDataException($"Duplicate entry in {label}.");
            }

            reconstructedPaths[i] = path;
            isTempEntry[i] = isTempDir;
            depths[i] = depth;
            result[path] = new(dir.Device, dir.Inode);
            if (isTempDir)
            {
                tempDirs.Add(path);
            }
        }

        return (result, tempDirs);
    }

    private static bool IsTempInstallDirName(string name) =>
        name.Length == 45 && name.StartsWith(".install-dir-", StringComparison.Ordinal) && IsLowerHex(name.AsSpan(13));

    internal static (Dictionary<string, DirectoryIdentity?> AllowedDirs, Dictionary<string, (string Sha256Hex, FileIdentity? ExpectedFileIdentity)> AllowedFileDigests) ValidateAllowedFileList(
        IReadOnlyList<RecordedAllowedFile> allowedFiles,
        Dictionary<string, DirectoryIdentity>? explicitAllowedDirs = null,
        bool requireExplicitFileIdentities = false)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var directories = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var allowedDirs = new Dictionary<string, DirectoryIdentity?>(StringComparer.Ordinal);
        if (explicitAllowedDirs is not null)
        {
            foreach (var (path, id) in explicitAllowedDirs)
            {
                allowedDirs[path] = id;
                directories[path] = path;
            }
        }
        else
        {
            allowedDirs["bin"] = null;
            allowedDirs["engine"] = null;
            allowedDirs["launchd"] = null;
        }

        var allowedFileDigests = new Dictionary<string, (string Sha256Hex, FileIdentity? ExpectedFileIdentity)>(StringComparer.Ordinal);
        foreach (var entry in allowedFiles)
        {
            if (entry is null || !IsValidAllowedFile(entry) || !seen.Add(entry.RelativePath) ||
                (requireExplicitFileIdentities && entry.ExpectedFileIdentity is null))
            {
                throw new InvalidDataException("Invalid staging journal file allowlist.");
            }

            allowedFileDigests[entry.RelativePath] = (entry.Sha256Hex, entry.ExpectedFileIdentity);
            for (var slash = entry.RelativePath.IndexOf('/'); slash >= 0; slash = entry.RelativePath.IndexOf('/', slash + 1))
            {
                var directory = entry.RelativePath[..slash];
                if (explicitAllowedDirs is not null)
                {
                    if (!explicitAllowedDirs.ContainsKey(directory))
                    {
                        throw new InvalidDataException("Staging journal file allowlist references an unrecorded directory.");
                    }
                }
                else
                {
                    if (directories.TryGetValue(directory, out var existing) &&
                        !string.Equals(existing, directory, StringComparison.Ordinal))
                    {
                        throw new InvalidDataException("Inconsistent directory casing in staging journal allowlist.");
                    }

                    directories[directory] = directory;
                    allowedDirs.TryAdd(directory, null);
                }
            }
        }

        return (allowedDirs, allowedFileDigests);
    }

    private static bool IsTempInstallRelativePath(string relative, Dictionary<string, DirectoryIdentity?> allowedDirs)
    {
        var slash = relative.LastIndexOf('/');
        if (slash <= 0 || !allowedDirs.ContainsKey(relative[..slash]))
        {
            return false;
        }

        var name = relative[(slash + 1)..];
        return name.Length == 41 && name.StartsWith(".install-", StringComparison.Ordinal) && IsLowerHex(name.AsSpan(9));
    }

    private static bool IsValidDirectorySegment(string name) =>
        !string.IsNullOrWhiteSpace(name) &&
        !name.StartsWith('.') &&
        !name.Contains('/') &&
        !name.Contains("..", StringComparison.Ordinal) &&
        name.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.');

    internal static bool IsValidStagingName(string name) =>
        name.Length == 41 && name.StartsWith(".staging-", StringComparison.Ordinal) && IsLowerHex(name.AsSpan(9));

    internal static bool IsValidQuarantineName(string name) =>
        name.Length == 42 && name.StartsWith(".removing-", StringComparison.Ordinal) && IsLowerHex(name.AsSpan(10));

    internal static bool IsValidAllowedFile(RecordedAllowedFile entry)
    {
        var relative = entry.RelativePath;
        if (string.IsNullOrWhiteSpace(relative) || !MihomoReleaseCatalog.IsSha256Hex(entry.Sha256Hex) ||
            (entry.ExpectedDevice is null) != (entry.ExpectedInode is null) ||
            (entry.ExpectedInode is not null && entry.ExpectedInode.Value == 0))
        {
            return false;
        }

        if (relative is "bin/switchboard-root" or "bin/switchboard-daemon" or "bin/switchboard"
            or "bin/switchboard-installer" or "engine/mihomo"
            or "launchd/com.switchboard.root.plist" or "launchd/com.switchboard.daemon.plist")
        {
            return true;
        }

        if (relative.StartsWith("engine/override-", StringComparison.Ordinal))
        {
            var suffix = relative["engine/override-".Length..];
            return MihomoReleaseCatalog.IsSha256Hex(suffix) &&
                string.Equals(suffix, entry.Sha256Hex, StringComparison.Ordinal);
        }

        return IsValidDashboardRelativePath(relative);
    }

    private static bool IsValidAllowedRelativeDirectory(string relative) =>
        relative is "bin" or "engine" or "launchd" or "dashboard" ||
        (relative.Length <= 4096 &&
         relative.StartsWith("dashboard/", StringComparison.Ordinal) &&
         !relative.EndsWith('/') &&
         !relative.Contains("//", StringComparison.Ordinal) &&
         !relative.Contains("..", StringComparison.Ordinal) &&
         !relative.Contains("/.", StringComparison.Ordinal) &&
         relative.Count(c => c == '/') <= 61 &&
         relative.All(c => char.IsAsciiLetterOrDigit(c) || c is '/' or '-' or '_' or '.'));

    private static bool IsValidRecordedValidatedFilePath(string relative)
    {
        if (string.IsNullOrWhiteSpace(relative))
        {
            return false;
        }

        var slash = relative.LastIndexOf('/');
        if (slash > 0 && IsValidAllowedRelativeDirectory(relative[..slash]))
        {
            var name = relative[(slash + 1)..];
            if (name.Length == 41 && name.StartsWith(".install-", StringComparison.Ordinal) && IsLowerHex(name.AsSpan(9)))
            {
                return true;
            }
        }

        return relative is "bin/switchboard-root" or "bin/switchboard-daemon" or "bin/switchboard"
                or "bin/switchboard-installer" or "engine/mihomo"
                or "launchd/com.switchboard.root.plist" or "launchd/com.switchboard.daemon.plist" ||
            (relative.StartsWith("engine/override-", StringComparison.Ordinal) &&
             MihomoReleaseCatalog.IsSha256Hex(relative["engine/override-".Length..])) ||
            IsValidDashboardRelativePath(relative);
    }

    private static bool IsValidDashboardRelativePath(string relative) =>
        relative.Length <= 4096 &&
        relative.StartsWith("dashboard/", StringComparison.Ordinal) &&
        !relative.EndsWith('/') &&
        !relative.Contains("//", StringComparison.Ordinal) &&
        !relative.Contains("..", StringComparison.Ordinal) &&
        !relative.Contains("/.", StringComparison.Ordinal) &&
        relative.Count(c => c == '/') <= 61 &&
        relative.All(c => char.IsAsciiLetterOrDigit(c) || c is '/' or '-' or '_' or '.') &&
        Path.GetExtension(relative) is ".html" or ".js" or ".mjs" or ".css" or ".svg" or ".png" or ".ico" or ".woff2" or ".json" or ".txt";

    private static bool IsLowerHex(ReadOnlySpan<char> value)
    {
        foreach (var ch in value)
        {
            if (ch is not ((>= '0' and <= '9') or (>= 'a' and <= 'f')))
            {
                return false;
            }
        }

        return value.Length > 0;
    }
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, MaxDepth = 8,
    AllowDuplicateProperties = false, RespectNullableAnnotations = true, RespectRequiredConstructorParameters = true,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow)]
[JsonSerializable(typeof(ReleaseState))]
[JsonSerializable(typeof(ReleaseProvenance))]
[JsonSerializable(typeof(StagingJournal))]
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
    internal const int MaxJournalBytes = 8 * 1024 * 1024;

    private T? Read<T>(string path, JsonTypeInfo<T> type, int maxBytes = MaxStateBytes) where T : class =>
        system.Exists(path)
            ? JsonSerializer.Deserialize(system.ReadFileBounded(path, maxBytes), type)
                ?? throw new InvalidDataException("Empty installer state.")
            : null;

    private void Write<T>(string path, T value, JsonTypeInfo<T> type, int maxBytes = MaxStateBytes)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(value, type);
        if (bytes.Length > maxBytes)
        {
            throw new IOException("Serialized installer state exceeds the permitted size limit.");
        }

        // SECURITY INVARIANT: INV-STATE-LEAST-PRIVILEGE
        // Only update-policy.json and release-state.json carry non-secret metadata needed by the
        // Daemon's update check (0640 root:_switchboard). All other records stay 0600 root:wheel.
        var daemonReadable = path == layout.UpdatePolicyPath || path == layout.ReleaseStatePath;
        system.PlaceFileAtomically(path, bytes, daemonReadable ? Modes.GroupFile : Modes.PrivateFile,
            InstallerLayout.RootUser, daemonReadable ? InstallerLayout.DaemonGroup : InstallerLayout.WheelGroup);
        if (!system.ReadFileBounded(path, maxBytes).AsSpan().SequenceEqual(bytes))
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

    public ReleaseProvenance? ReadReleaseProvenance()
    {
        var provenance = Read(layout.ReleaseProvenancePath, Json.ReleaseProvenance);
        provenance?.Validate();
        return provenance;
    }

    public void WriteReleaseProvenance(ReleaseProvenance provenance)
    {
        provenance.Validate();
        Write(layout.ReleaseProvenancePath, provenance, Json.ReleaseProvenance);
    }

    public StagingJournal? ReadStagingJournal()
    {
        var journal = Read(layout.StagingJournalPath, Json.StagingJournal, MaxJournalBytes);
        journal?.Validate();
        return journal;
    }

    public void WriteStagingJournal(StagingJournal journal)
    {
        journal.Validate();
        Write(layout.StagingJournalPath, journal, Json.StagingJournal, MaxJournalBytes);
    }

    public void DeleteStagingJournal() => system.DeleteFileNoFollow(layout.StagingJournalPath);

    public void WriteUpdatePolicy(UpdatePolicy policy) => Write(layout.UpdatePolicyPath,
        new UpdatePolicyDocument(1, policy.Channel, policy.Mode, policy.UpdatedAtUtc, policy.FeedBaseUrl), Json.UpdatePolicyDocument);
    public void WriteCaTrustRecord(CaTrustRecord record) => Write(layout.CaTrustRecordPath, record, Json.CaTrustRecord);
    public void WriteEngineBinaryState(EngineBinaryState state) => Write(layout.EngineBinaryStatePath,
        EngineBinaryStateDocument.From(state), Json.EngineBinaryStateDocument);
    public void WriteReleaseState(ReleaseState state) => Write(layout.ReleaseStatePath, state, Json.ReleaseState);
}
