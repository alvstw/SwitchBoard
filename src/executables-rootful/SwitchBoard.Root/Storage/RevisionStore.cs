using System.Globalization;
using System.Text;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Mihomo;
using SwitchBoard.Root.Ipc;
using SwitchBoard.Root.Layout;
using SwitchBoard.Root.MacOS.Native;

namespace SwitchBoard.Root.Storage;

public sealed record RevisionOutcomeRecord(long ActiveRevision, long PreviousGoodRevision, long LastOperationId,
    string LastOutcome, DateTimeOffset UpdatedAtUtc, int SchemaVersion = 1, long? InFlightRevision = null);

public sealed class RevisionStore(RootLayout layout, RootFilesystem files)
{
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

    // SECURITY INVARIANT: INV-ROOT-CLOSED-CONFIG
    // Only the supervisor's single writer can create a revision. Never replace a retained revision.
    public UnitResult Stage(long revision, string compiledYaml, string contentDigest)
    {
        if (revision <= 0 || !PrivateFiles.IsDigest(contentDigest) || string.IsNullOrEmpty(compiledYaml) ||
            compiledYaml.Length > NetworkLimits.MaxCompiledConfigBytes)
        {
            return new InvalidValueError("Invalid revision, content or digest.");
        }

        lock (_writer)
        {
            var created = false;
            try
            {
                var bytes = new UTF8Encoding(false, true).GetBytes(compiledYaml);
                if (PrivateFiles.Digest(bytes) != contentDigest)
                {
                    return new SecurityViolationError("Revision digest does not match.");
                }

                if (MihomoConfigVerifier.VerifyYaml(bytes, layout.EngineProvidersDir).IsFailure)
                {
                    return new ValidationFailedError("Compiled configuration refused.");
                }

                var directory = layout.RevisionDir(revision);
                files.EnsureDirectory(layout.RevisionsDir);
                if (Directory.Exists(directory) || files.Exists(directory))
                {
                    return new ConflictError("Revision already exists.");
                }

                files.EnsureDirectory(directory);
                created = true;
                files.PlaceFileAtomically(layout.RevisionConfigPath(revision), bytes);
                files.PlaceFileAtomically(directory + "/sha256", Encoding.ASCII.GetBytes(contentDigest));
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

    public byte[] ReadVerified(long revision)
    {
        var path = layout.RevisionConfigPath(revision);
        var pin = layout.RevisionDir(revision) + "/sha256";
        if (!files.VerifyRegularFile(path) || !files.VerifyRegularFile(pin))
        {
            throw new InvalidDataException("Missing private revision or pin.");
        }

        var content = files.ReadFileBounded(path, NetworkLimits.MaxCompiledConfigBytes);
        if (PrivateFiles.Digest(content) != Encoding.ASCII.GetString(files.ReadFileBounded(pin, 64)) ||
            MihomoConfigVerifier.VerifyYaml(content, layout.EngineProvidersDir).IsFailure)
        {
            throw new InvalidDataException("Revision verification failed.");
        }

        return content;
    }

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
