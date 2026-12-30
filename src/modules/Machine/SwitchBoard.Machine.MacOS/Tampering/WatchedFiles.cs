using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Tampering;
using SwitchBoard.Machine.MacOS.Files;

namespace SwitchBoard.Machine.MacOS.Tampering;

internal static class WatchedFiles
{
    private const int MostBytes = 256 * 1024;
    private const int MostEntriesPerFolder = 4 * TamperingLimits.MostMembers;

    public static UnitResult ReadHosts(WatchedMembers members, string path) =>
        BoundedFile.Read(path, MostBytes).Bind(bytes => members.Add("hosts", DomainSeparatedFingerprint(0x00, bytes)));

    public static UnitResult ReadOptional(WatchedMembers members, string path, string identity)
    {
        var read = BoundedFile.Read(path, MostBytes);
        return read.IsFailure && read.Error is SourceReadError { Fault: ReadFault.NotThere }
            ? UnitResult.Success()
            : read.Bind(bytes => members.Add(identity, DomainSeparatedFingerprint(0x00, bytes)));
    }

    public static UnitResult ReadFolder(WatchedMembers members, string folder, string scope,
        string suffix, CancellationToken cancellationToken, bool required = false, bool skipLinks = true,
        Func<string, Result<Fingerprint>>? whenRefused = null, Func<string, UnitResult>? readSubfolder = null,
        bool recordLinks = false)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!Path.IsPathFullyQualified(folder))
        {
            return new SourceReadError(ReadFault.NotAFolder, "The watched folder has no absolute path.");
        }

        var check = BoundedFile.IsAFolder(folder);
        if (check.IsFailure)
        {
            return !required && check.Error is SourceReadError { Fault: ReadFault.NotThere } ? UnitResult.Success() : check;
        }

        // SECURITY INVARIANT: PRES-MACHINE-READERS
        // Enumerate one level only. Never follow a link to read file contents. A missing directory
        // is empty, but losing a file or the directory during enumeration invalidates the set.
        // Required folders were checked above. Only managed preferences request a second, bounded level.
        var visited = 0;
        foreach (var entry in new DirectoryInfo(folder).EnumerateFileSystemInfos())
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (++visited > MostEntriesPerFolder)
            {
                return new SourceReadError(ReadFault.TooManyValues, "The folder contains too many entries to scan.");
            }

            if (entry is DirectoryInfo)
            {
                // A link whose target is a directory is returned as a DirectoryInfo on macOS.
                if ((entry.Attributes & FileAttributes.ReparsePoint) != 0)
                {
                    if (recordLinks && entry.Name.EndsWith(suffix, StringComparison.Ordinal))
                    {
                        var recorded = RecordSymlink(members, scope, entry);
                        if (recorded.IsFailure)
                        {
                            return recorded;
                        }

                        continue;
                    }

                    if (!skipLinks)
                    {
                        return new SourceReadError(ReadFault.Link, "The watched folder contains a directory link.");
                    }

                    continue;
                }

                if (readSubfolder is not null)
                {
                    var nested = readSubfolder(entry.FullName);
                    if (nested.IsFailure)
                    {
                        return nested;
                    }
                }

                continue;
            }

            if (!entry.Name.EndsWith(suffix, StringComparison.Ordinal))
            {
                continue;
            }

            var read = BoundedFile.Read(entry.FullName, MostBytes);
            if (read.IsFailure && read.Error is SourceReadError failure)
            {
                if (failure.Fault == ReadFault.Link && recordLinks)
                {
                    var recorded = RecordSymlink(members, scope, entry);
                    if (recorded.IsFailure)
                    {
                        return recorded;
                    }

                    continue;
                }

                if (failure.Fault == ReadFault.NotAFile || (skipLinks && failure.Fault == ReadFault.Link))
                {
                    continue;
                }
            }

            var refusedFallback = whenRefused is not null && read.IsFailure && read.Error is SourceReadError { Fault: ReadFault.Refused };
            var fingerprint = refusedFallback
                ? whenRefused!(entry.FullName)
                : read.Map(static bytes => DomainSeparatedFingerprint(0x00, bytes));
            var detail = refusedFallback ? "Metadata only (read refused)" : null;
            var added = fingerprint.Bind(value => members.Add($"{scope}/{entry.Name}", value, detail));
            if (added.IsFailure)
            {
                return added;
            }
        }

        return BoundedFile.IsAFolder(folder);
    }

    // SECURITY INVARIANT: PRES-MACHINE-READERS
    // Record symlinks by their raw readlink target bytes, domain-separated (0x01 vs 0x00 regular file),
    // without ever opening, following, or lossily UTF-8 decoding the target.
    private static UnitResult RecordSymlink(WatchedMembers members, string scope, FileSystemInfo entry) =>
        BoundedFile.ReadLinkTargetBytes(entry.FullName)
            .Map(static targetBytes => DomainSeparatedFingerprint(0x01, targetBytes))
            .Bind(value => members.Add($"{scope}/{entry.Name}", value, "Symlink"));

    private static Fingerprint DomainSeparatedFingerprint(byte kindTag, ReadOnlySpan<byte> payload)
    {
        var framed = new byte[payload.Length + 1];
        framed[0] = kindTag;
        payload.CopyTo(framed.AsSpan(1));
        return Fingerprint.Of(framed);
    }
}
