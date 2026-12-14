using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Internal.Configuration;
using SwitchBoard.Network.Mihomo;
using SwitchBoard.Root.Ipc;
using SwitchBoard.Root.Layout;
using SwitchBoard.Root.MacOS.Native;

namespace SwitchBoard.Root.Storage;

public sealed record RevisionOutcomeRecord(long ActiveRevision, long PreviousGoodRevision, long LastOperationId,
    string LastOutcome, DateTimeOffset UpdatedAtUtc, int SchemaVersion = 1, long? InFlightRevision = null,
    bool IsRollback = false);

public sealed record CompiledRevisionCandidate(
    NetworkConfiguration Configuration,
    NetworkManagementPlan Plan,
    bool RequiresRestart,
    string CompiledDigestHex,
    byte[] CompiledYamlBytes,
    byte[] SnapshotBytes,
    string SnapshotDigestHex)
{
    // SECURITY INVARIANT: INV-SECRETS-ISOLATED
    public override string ToString() =>
        $"CompiledRevisionCandidate(Digest={CompiledDigestHex}, Restart={RequiresRestart}, Guard={Plan.EffectiveGuardMode})";
}

public sealed record VerifiedRevision(
    byte[] CompiledYamlBytes,
    NetworkConfiguration Configuration,
    NetworkManagementPlan Plan)
{
    // SECURITY INVARIANT: INV-SECRETS-ISOLATED
    public override string ToString() =>
        $"VerifiedRevision(ConfigId={Configuration.Id}, Guard={Plan.EffectiveGuardMode})";
}

public sealed class RevisionStore(RootLayout layout, RootFilesystem files)
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private readonly MihomoConfigCompiler _compiler = new(new MihomoConfigVerifier());
    private readonly Lock _writer = new();

    public RevisionOutcomeRecord? ReadOutcome()
    {
        var value = files.Read(layout.RevisionStatePath, RootJsonContext.Default.RevisionOutcomeRecord);
        if (value is not null && (value.SchemaVersion != 1 || value.ActiveRevision < 0 || value.PreviousGoodRevision < 0 ||
            value.LastOperationId < 1 || value.InFlightRevision is <= 0 || value.UpdatedAtUtc.Offset != TimeSpan.Zero ||
            value.LastOutcome is not ("Pending" or "Committed" or "RolledBack" or "Rejected" or "RollbackFailed" or "Interrupted")))
        {
            throw new InvalidDataException("Invalid revision outcome.");
        }

        return value;
    }

    public void SaveOutcome(RevisionOutcomeRecord record) =>
        files.Write(layout.RevisionStatePath, record, RootJsonContext.Default.RevisionOutcomeRecord);

    // SECURITY INVARIANT: INV-ROOT-CLOSED-CONFIG & INV-SECRETS-ISOLATED
    // Root independently parses the canonical snapshot, validates exit-only secrets 1:1, compiles YAML with the
    // shared whitelist-driven compiler, checks the declared digest, and re-verifies against the derived guard policy.
    public Result<CompiledRevisionCandidate> CompileCandidate(
        string canonicalSnapshotJson,
        IReadOnlyDictionary<Guid, string>? resolvedSecrets,
        string expectedCompiledDigestHex,
        NetworkConfiguration? previous)
    {
        if (!PrivateFiles.IsDigest(expectedCompiledDigestHex)
            || string.IsNullOrEmpty(canonicalSnapshotJson)
            || canonicalSnapshotJson.Length > NetworkLimits.MaxCompiledConfigBytes)
        {
            return new InvalidValueError("Invalid revision content or digest.");
        }

        if (resolvedSecrets is not null && resolvedSecrets.Count > NetworkLimits.MaxExits)
        {
            return new SecurityViolationError("Submitted secret count exceeds exit limit.");
        }

        byte[] snapshotBytes;
        try
        {
            snapshotBytes = StrictUtf8.GetBytes(canonicalSnapshotJson);
        }
        catch (EncoderFallbackException)
        {
            return new ValidationFailedError("Canonical configuration contains invalid UTF-16 surrogates.");
        }

        if (snapshotBytes.Length > NetworkLimits.MaxCompiledConfigBytes)
        {
            return new InvalidValueError("Canonical configuration exceeds byte limit.");
        }

        var parsed = CanonicalConfigJsonCodec.Deserialize(canonicalSnapshotJson, requireCanonicalEncoding: true);
        if (parsed.IsFailure)
        {
            return new ValidationFailedError("Canonical configuration refused.");
        }

        var configuration = parsed.Value;
        var exitSecrets = new Dictionary<SecretReference, string>();
        foreach (var exit in configuration.Exits)
        {
            if (exit.SecretRef is not { } secretRef)
            {
                continue;
            }

            if (resolvedSecrets is null
                || !resolvedSecrets.TryGetValue(secretRef.Value, out var payload)
                || string.IsNullOrEmpty(payload)
                || StrictUtf8.GetByteCount(payload) > 16_384)
            {
                return new ValidationFailedError("Required exit secret is missing or invalid.");
            }

            if (!exitSecrets.TryAdd(secretRef, payload))
            {
                return new ValidationFailedError("Duplicate exit secret reference.");
            }
        }

        if ((resolvedSecrets?.Count ?? 0) != exitSecrets.Count)
        {
            return new SecurityViolationError("Unreferenced secret material submitted to supervisor.");
        }

        var compiled = _compiler.Compile(configuration, exitSecrets, previous, layout.EngineProvidersDir);
        if (compiled.IsFailure)
        {
            return new ValidationFailedError("Compiled configuration refused.");
        }

        var yamlBytes = StrictUtf8.GetBytes(compiled.Value.Payload);
        var actualDigest = PrivateFiles.Digest(yamlBytes);
        if (!string.Equals(actualDigest, expectedCompiledDigestHex, StringComparison.Ordinal))
        {
            CryptographicOperations.ZeroMemory(yamlBytes);
            return new SecurityViolationError("Revision digest does not match.");
        }

        var plan = configuration.CreateManagementPlan();
        var policy = new MihomoVerificationPolicy(layout.EngineProvidersDir, plan.EffectiveGuardMode);
        if (MihomoConfigVerifier.VerifyYaml(yamlBytes, policy).IsFailure)
        {
            CryptographicOperations.ZeroMemory(yamlBytes);
            return new ValidationFailedError("Compiled configuration failed far-side verification.");
        }

        return new CompiledRevisionCandidate(
            configuration,
            plan,
            compiled.Value.RequiresProcessRestart,
            actualDigest,
            yamlBytes,
            snapshotBytes,
            PrivateFiles.Digest(snapshotBytes));
    }

    // SECURITY INVARIANT: INV-ROOT-CLOSED-CONFIG
    // Only the supervisor's single writer can create a revision. Never replace a retained revision.
    public UnitResult WriteStaged(long revision, CompiledRevisionCandidate candidate)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        if (revision <= 0)
        {
            return new InvalidValueError("Invalid revision number.");
        }

        lock (_writer)
        {
            var created = false;
            try
            {
                var directory = layout.RevisionDir(revision);
                files.EnsureDirectory(layout.RevisionsDir);
                if (Directory.Exists(directory) || files.Exists(directory))
                {
                    return new ConflictError("Revision already exists.");
                }

                files.EnsureDirectory(directory);
                created = true;
                files.PlaceFileAtomically(layout.RevisionConfigPath(revision), candidate.CompiledYamlBytes);
                files.PlaceFileAtomically(directory + "/sha256", Encoding.ASCII.GetBytes(candidate.CompiledDigestHex));
                files.PlaceFileAtomically(layout.RevisionSnapshotPath(revision), candidate.SnapshotBytes);
                files.PlaceFileAtomically(layout.RevisionSnapshotPinPath(revision), Encoding.ASCII.GetBytes(candidate.SnapshotDigestHex));
                return UnitResult.Success();
            }
            catch (Exception ex) when (PrivateFiles.IsStorageFailure(ex))
            {
                if (created)
                {
                    Delete(revision);
                }

                return new UnavailableError("Could not stage the revision.");
            }
        }
    }

    public VerifiedRevision ReadVerifiedRevision(long revision)
    {
        var configPath = layout.RevisionConfigPath(revision);
        var configPin = layout.RevisionDir(revision) + "/sha256";
        var snapshotPath = layout.RevisionSnapshotPath(revision);
        var snapshotPin = layout.RevisionSnapshotPinPath(revision);
        if (!files.VerifyRegularFile(configPath)
            || !files.VerifyRegularFile(configPin)
            || !files.VerifyRegularFile(snapshotPath)
            || !files.VerifyRegularFile(snapshotPin))
        {
            throw new InvalidDataException("Missing private revision or pin.");
        }

        var snapshotBytes = files.ReadFileBounded(snapshotPath, NetworkLimits.MaxCompiledConfigBytes);
        if (PrivateFiles.Digest(snapshotBytes) != Encoding.ASCII.GetString(files.ReadFileBounded(snapshotPin, 64)))
        {
            throw new InvalidDataException("Revision snapshot pin mismatch.");
        }

        var snapshotJson = StrictUtf8.GetString(snapshotBytes);
        var parsed = CanonicalConfigJsonCodec.Deserialize(snapshotJson, requireCanonicalEncoding: true);
        if (parsed.IsFailure)
        {
            throw new InvalidDataException("Revision snapshot verification failed.");
        }

        var configuration = parsed.Value;
        var plan = configuration.CreateManagementPlan();
        var content = files.ReadFileBounded(configPath, NetworkLimits.MaxCompiledConfigBytes);
        var policy = new MihomoVerificationPolicy(layout.EngineProvidersDir, plan.EffectiveGuardMode);
        if (PrivateFiles.Digest(content) != Encoding.ASCII.GetString(files.ReadFileBounded(configPin, 64))
            || MihomoConfigVerifier.VerifyYaml(content, policy).IsFailure)
        {
            throw new InvalidDataException("Revision verification failed.");
        }

        return new VerifiedRevision(content, configuration, plan);
    }

    public byte[] ReadVerified(long revision) => ReadVerifiedRevision(revision).CompiledYamlBytes;

    public NetworkConfiguration ReadVerifiedConfiguration(long revision) => ReadVerifiedRevision(revision).Configuration;

    public void SwapActive(long revision) => Swap(layout.ActiveConfigPath, revision);
    public void SwapLkg(long revision) => Swap(layout.LkgConfigPath, revision);

    private void Swap(string path, long revision)
    {
        ReadVerified(revision);
        files.SwapSymlinkAtomically(path, layout.RevisionConfigPath(revision));
    }

    internal void RestorePointers(long revision)
    {
        foreach (var path in new[] { layout.ActiveConfigPath, layout.LkgConfigPath })
        {
            var target = files.ReadLink(path);
            if (revision == 0)
            {
                if (target is not null)
                {
                    files.DeleteFileNoFollow(path);
                    if (files.ReadLink(path) is not null)
                    {
                        throw new IOException("Unexpected revision pointer.");
                    }
                }
            }
            else if (target != RootLayout.PhysicalPath(layout.RevisionConfigPath(revision)))
            {
                Swap(path, revision);
            }
        }
    }

    internal void Delete(long revision) => files.DeleteDirectoryRecursive(layout.RevisionDir(revision));

    internal static long ParseRevision(string? name) =>
        name is not null && name.StartsWith("rev-", StringComparison.Ordinal) && name.Length > 4 && name[4] != '0' &&
        long.TryParse(name.AsSpan(4), NumberStyles.None, CultureInfo.InvariantCulture, out var n) && n > 0 ? n : 0;

    public void PruneOldRevisions(int keepCount, long activeRevision, long previousGoodRevision, long? inFlightRevision)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(keepCount);
        if (!Directory.Exists(layout.RevisionsDir))
        {
            return;
        }

        var keep = new HashSet<long> { activeRevision, previousGoodRevision, inFlightRevision ?? 0 };
        keep.Remove(0);
        foreach (var revision in Directory.EnumerateDirectories(layout.RevisionsDir, "rev-*")
                     .Select(path => ParseRevision(Path.GetFileName(path))).Where(n => n > 0).OrderDescending())
        {
            if (keep.Count < keepCount)
            {
                keep.Add(revision);
            }
            else if (!keep.Contains(revision))
            {
                Delete(revision);
            }
        }
    }
}
