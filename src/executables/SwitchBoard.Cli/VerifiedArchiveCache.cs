using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;
using SwitchBoard.Kernel;
using SwitchBoard.Release;
using static SwitchBoard.Cli.CliDarwinNative;

namespace SwitchBoard.Cli;

internal sealed record VerifiedArchiveIdentity(int Device, ulong Inode, long Size);

internal sealed class PinnedArchiveDirectory(string path, SafeFileHandle handle, bool isDefault) : IDisposable
{
    internal string Path { get; } = path;
    internal SafeFileHandle Handle { get; } = handle;
    internal bool IsDefault { get; } = isDefault;
    public void Dispose() => Handle.Dispose();
}

internal static class VerifiedArchiveCache
{
    internal const int MaxManifestBytes = 262_144;
    internal const int MaxSignatureBytes = 4_096;
    private const int MaxZipEntries = 512;
    private const UnixFileMode DirMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;

    internal static Result<PinnedArchiveDirectory> OpenOrCreateDirectory(
        string? outputDirectory, string? home, uint expectedUid)
    {
        var isDefault = outputDirectory is null;
        string target;
        if (outputDirectory is not null)
        {
            if (!CliOutput.IsSingleLine(outputDirectory))
            {
                return new InvalidValueError("Output directory must be a single-line path.");
            }

            target = Path.TrimEndingDirectorySeparator(Path.GetFullPath(outputDirectory));
            if (target == "/")
            {
                return new InvalidValueError("Choose an output directory other than /.");
            }
        }
        else
        {
            if (home is null || !CliOutput.IsSingleLine(home) || !Path.IsPathFullyQualified(home) ||
                Path.GetFullPath(home) != home || home == "/")
            {
                return new InvalidValueError("Set HOME to the absolute path of your macOS home directory, or pass --output DIR.");
            }

            target = Path.Combine(home, ".cache", "switchboard", "updates");
        }

        target = ExpandKnownAlias(target);
        try
        {
            var ancestorCheck = ValidateExistingAncestors(target, checkWritableAncestors: !isDefault);
            if (ancestorCheck.TryGetError(out var ancestorErr))
            {
                return ancestorErr;
            }

            var fd = Open(target, OpenNoFollowAnyDirFlags);
            if (fd < 0 && Marshal.GetLastPInvokeError() == ErrnoNoEntry)
            {
                Directory.CreateDirectory(target, DirMode);
                fd = Open(target, OpenNoFollowAnyDirFlags);
            }

            if (fd < 0)
            {
                return new SecurityViolationError("Refusing to download into an invalid or symlinked directory.");
            }

            var handle = new SafeFileHandle(fd, ownsHandle: true);
            if (Fstat(handle, out var dirStatus) != 0 || (dirStatus.Mode & KindMask) != DirKind)
            {
                handle.Dispose();
                return new SecurityViolationError("Refusing to download into an invalid or symlinked directory.");
            }

            if (dirStatus.Owner != expectedUid)
            {
                handle.Dispose();
                return new SecurityViolationError("Refusing to download into a directory owned by another user.");
            }

            var perms = dirStatus.Mode & PermissionBitsMask;
            if (isDefault)
            {
                if (perms != Mode0700 && Fchmod(handle, Mode0700) != 0)
                {
                    handle.Dispose();
                    return new UnavailableError("Could not secure the download directory permissions.");
                }
            }
            else if ((perms & GroupOrOtherWrite) != 0)
            {
                handle.Dispose();
                return new SecurityViolationError("Refusing to download into a group- or world-writable directory.");
            }

            return new PinnedArchiveDirectory(target, handle, isDefault);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new UnavailableError("Could not create or access the download directory.");
        }
    }

    // SECURITY INVARIANT: INV-SIGNED-RELEASES. Reuse a cached archive only after verifying via a
    // pinned O_NOFOLLOW_ANY directory descriptor and single O_NOFOLLOW file descriptor that it is an
    // owner-only 0600 single-link regular file matching the freshly verified ChannelManifest size,
    // SHA-256, and inner signed BundleManifest.
    internal static Result<VerifiedArchiveIdentity?> InspectCachedArchive(
        PinnedArchiveDirectory dir,
        string fileName,
        ChannelManifest manifest,
        ChannelArtifactRecord artifact,
        ReleaseTrustRing trustRing,
        uint expectedUid)
    {
        if (!VerifyPinnedDirectory(dir.Handle, expectedUid, dir.IsDefault))
        {
            return new SecurityViolationError("The archive destination directory failed ownership or permission checks.");
        }

        if (FstatAt(dir.Handle, fileName, out var entryStatus, AtSymlinkNoFollow) != 0)
        {
            return Marshal.GetLastPInvokeError() == ErrnoNoEntry
                ? (VerifiedArchiveIdentity?)null
                : new SecurityViolationError("Could not inspect the archive destination.");
        }

        var kind = entryStatus.Mode & KindMask;
        if (kind == SymlinkKind)
        {
            return new SecurityViolationError("Refusing to overwrite a symlink at the archive destination.");
        }

        if (kind != RegularKind)
        {
            return new SecurityViolationError("Refusing to use a non-regular file at the archive destination.");
        }

        var fd = OpenAt(dir.Handle, fileName, OpenNonBlocking | OpenNoFollow | OpenCloseOnExec);
        if (fd < 0)
        {
            return (VerifiedArchiveIdentity?)null;
        }

        using var handle = new SafeFileHandle(fd, ownsHandle: true);
        if (Fstat(handle, out var stat) != 0 || !IsSafeCachedRegularFile(stat, expectedUid, artifact.ZipSizeBytes))
        {
            return (VerifiedArchiveIdentity?)null;
        }

        try
        {
            using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var buffer = new byte[64 * 1024];
            long offset = 0;
            while (offset < artifact.ZipSizeBytes)
            {
                var toRead = (int)Math.Min(buffer.Length, artifact.ZipSizeBytes - offset);
                var read = PRead(handle, buffer.AsSpan(0, toRead), offset);
                if (read == 0)
                {
                    return (VerifiedArchiveIdentity?)null;
                }

                hasher.AppendData(buffer, 0, read);
                offset += read;
            }

            Span<byte> extraByte = stackalloc byte[1];
            if (PRead(handle, extraByte, artifact.ZipSizeBytes) != 0 ||
                Fstat(handle, out var afterStat) != 0 ||
                !IsSafeCachedRegularFile(afterStat, expectedUid, artifact.ZipSizeBytes) ||
                afterStat.Device != stat.Device ||
                afterStat.Inode != stat.Inode)
            {
                return (VerifiedArchiveIdentity?)null;
            }

            var actualSha = Convert.ToHexStringLower(hasher.GetHashAndReset());
            if (!string.Equals(actualSha, artifact.ZipSha256Hex, StringComparison.Ordinal))
            {
                return (VerifiedArchiveIdentity?)null;
            }

            using var stream = new VerifiedFdReadStream(handle, artifact.ZipSizeBytes);
            using var archive = new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen: true);
            if (VerifyInnerBundleManifest(archive, manifest, artifact, trustRing).IsFailure)
            {
                return (VerifiedArchiveIdentity?)null;
            }

            return new VerifiedArchiveIdentity(afterStat.Device, afterStat.Inode, afterStat.Size);
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException)
        {
            return (VerifiedArchiveIdentity?)null;
        }
    }

    internal static UnitResult PublishVerifiedTempFile(
        PinnedArchiveDirectory dir, string tempFileName, string finalFileName, uint expectedUid)
    {
        if (!VerifyPinnedDirectory(dir.Handle, expectedUid, dir.IsDefault))
        {
            return new SecurityViolationError("The archive destination directory failed ownership or permission checks.");
        }

        if (FstatAt(dir.Handle, finalFileName, out var destStatus, AtSymlinkNoFollow) == 0)
        {
            if ((destStatus.Mode & KindMask) == SymlinkKind)
            {
                return new SecurityViolationError("Refusing to overwrite a symlink at the archive destination.");
            }

            if ((destStatus.Mode & KindMask) != RegularKind)
            {
                return new SecurityViolationError("Refusing to overwrite a non-regular file at the archive destination.");
            }
        }
        else if (Marshal.GetLastPInvokeError() != ErrnoNoEntry)
        {
            return new SecurityViolationError("Could not inspect the archive destination.");
        }

        if (RenameAt(dir.Handle, tempFileName, dir.Handle, finalFileName) != 0)
        {
            return new UnavailableError("Could not publish the verified release archive.");
        }

        return UnitResult.Success();
    }

    internal static void DeleteTempFileQuietly(PinnedArchiveDirectory dir, string tempFileName)
    {
        try
        {
            if (FstatAt(dir.Handle, tempFileName, out var status, AtSymlinkNoFollow) == 0 &&
                (status.Mode & KindMask) == RegularKind)
            {
                _ = UnlinkAt(dir.Handle, tempFileName, 0);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
        }
    }

    internal static void DeleteVerifiedArchiveNoFollow(
        string archivePath, VerifiedArchiveIdentity? expectedIdentity = null, uint? expectedUid = null)
    {
        try
        {
            var directory = Path.GetDirectoryName(archivePath);
            var fileName = Path.GetFileName(archivePath);
            if (string.IsNullOrEmpty(directory) || string.IsNullOrEmpty(fileName))
            {
                return;
            }

            var fd = Open(directory, OpenNoFollowAnyDirFlags);
            if (fd < 0)
            {
                return;
            }

            using var dirHandle = new SafeFileHandle(fd, ownsHandle: true);
            var uid = expectedUid ?? GetEffectiveUid();
            if (!VerifyPinnedDirectory(dirHandle, uid, requireStrict0700: false))
            {
                return;
            }

            if (FstatAt(dirHandle, fileName, out var status, AtSymlinkNoFollow) != 0 ||
                (status.Mode & KindMask) != RegularKind ||
                status.Links != 1 ||
                status.Owner != uid ||
                (status.Mode & PermissionBitsMask) != Mode0600)
            {
                return;
            }

            if (expectedIdentity is { } id &&
                (status.Device != id.Device || status.Inode != id.Inode || status.Size != id.Size))
            {
                return;
            }

            _ = UnlinkAt(dirHandle, fileName, 0);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            // Never turn a committed upgrade into a failure because of cache cleanup.
        }
    }

    internal static UnitResult VerifyInnerBundleManifest(
        Stream seekableStream, ChannelManifest channelManifest, ChannelArtifactRecord channelArtifact, ReleaseTrustRing trustRing)
    {
        try
        {
            using var archive = new ZipArchive(seekableStream, ZipArchiveMode.Read, leaveOpen: true);
            return VerifyInnerBundleManifest(archive, channelManifest, channelArtifact, trustRing);
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException)
        {
            return new SecurityViolationError("The downloaded file is not a valid release zip archive.");
        }
    }

    internal static UnitResult VerifyInnerBundleManifest(
        ZipArchive archive, ChannelManifest channelManifest, ChannelArtifactRecord channelArtifact, ReleaseTrustRing trustRing)
    {
        try
        {
            if (archive.Entries.Count is 0 or > MaxZipEntries)
            {
                return new SecurityViolationError("The downloaded archive entry count is invalid.");
            }

            var fileEntries = new List<(string Name, ZipArchiveEntry Entry)>(archive.Entries.Count);
            foreach (var entry in archive.Entries)
            {
                var mode = (entry.ExternalAttributes >> 16) & KindMask;
                if (mode == SymlinkKind)
                {
                    return new SecurityViolationError("The downloaded archive contains a forbidden symlink entry.");
                }

                if (entry.FullName.EndsWith('/')) continue;
                fileEntries.Add((entry.FullName, entry));
            }

            if (fileEntries.Count == 0)
            {
                return new SecurityViolationError("The downloaded archive is empty.");
            }

            string? sharedRoot = null;
            var firstSlash = fileEntries[0].Name.IndexOf('/');
            if (firstSlash > 0)
            {
                var candidate = fileEntries[0].Name[..(firstSlash + 1)];
                if (candidate.StartsWith("switchboard-", StringComparison.Ordinal) &&
                    candidate[..^1].All(static c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.') &&
                    fileEntries.All(item => item.Name.StartsWith(candidate, StringComparison.Ordinal)))
                {
                    sharedRoot = candidate;
                }
            }

            byte[]? innerJson = null;
            byte[]? innerSig = null;
            foreach (var (rawName, entry) in fileEntries)
            {
                var relative = sharedRoot is null ? rawName : rawName[sharedRoot.Length..];
                if (string.Equals(relative, BundleManifest.FileName, StringComparison.OrdinalIgnoreCase))
                {
                    if (innerJson is not null || relative != BundleManifest.FileName)
                    {
                        return new SecurityViolationError("The downloaded archive contains duplicate or invalid bundle manifests.");
                    }

                    innerJson = ReadZipEntryBounded(entry, MaxManifestBytes);
                    if (innerJson is null)
                    {
                        return new SecurityViolationError("The inner bundle manifest exceeds its size limit or is corrupt.");
                    }
                }
                else if (string.Equals(relative, BundleManifest.SignatureFileName, StringComparison.OrdinalIgnoreCase))
                {
                    if (innerSig is not null || relative != BundleManifest.SignatureFileName)
                    {
                        return new SecurityViolationError("The downloaded archive contains duplicate or invalid bundle signatures.");
                    }

                    innerSig = ReadZipEntryBounded(entry, MaxSignatureBytes);
                    if (innerSig is null)
                    {
                        return new SecurityViolationError("The inner bundle signature exceeds its size limit or is corrupt.");
                    }
                }
            }

            if (innerJson is null || innerSig is null)
            {
                return new SecurityViolationError("The downloaded archive is missing its signed inner bundle manifest.");
            }

            var verified = ReleaseSignatureVerifier.VerifyBundleManifest(innerJson, innerSig, trustRing);
            if (verified.TryGetError(out var error)) return error;

            var inner = verified.Value;
            if (inner.Version != channelManifest.Version ||
                inner.Channel != channelManifest.Channel ||
                inner.OldestUpgradable != channelManifest.OldestUpgradable ||
                (inner.ManifestSequence is not null && inner.ManifestSequence != channelManifest.ManifestSequence) ||
                inner.Artifact != channelArtifact.Bundle)
            {
                return new SecurityViolationError("The inner bundle manifest does not match the signed channel manifest.");
            }

            return UnitResult.Success();
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException)
        {
            return new SecurityViolationError("The downloaded file is not a valid release zip archive.");
        }
    }

    private static UnitResult ValidateExistingAncestors(string target, bool checkWritableAncestors)
    {
        var cursor = target;
        while (!string.IsNullOrEmpty(cursor) && cursor != "/")
        {
            if (Lstat(cursor, out var status) == 0)
            {
                if ((status.Mode & KindMask) == SymlinkKind)
                {
                    return new SecurityViolationError("Refusing to download into a path containing a symbolic link.");
                }

                if ((status.Mode & KindMask) != DirKind)
                {
                    return new SecurityViolationError("Download path contains a non-directory entry.");
                }

                if (checkWritableAncestors &&
                    !string.Equals(cursor, target, StringComparison.Ordinal) &&
                    (status.Mode & GroupOrOtherWrite) != 0 &&
                    (status.Mode & StickyBit) == 0)
                {
                    return new SecurityViolationError("Refusing to download through a non-sticky group- or world-writable directory.");
                }
            }
            else if (Marshal.GetLastPInvokeError() != ErrnoNoEntry)
            {
                return new UnavailableError("Could not inspect the download directory.");
            }

            cursor = Path.GetDirectoryName(cursor);
        }

        return UnitResult.Success();
    }

    private static bool VerifyPinnedDirectory(SafeFileHandle handle, uint expectedUid, bool requireStrict0700) =>
        Fstat(handle, out var status) == 0 &&
        (status.Mode & KindMask) == DirKind &&
        status.Owner == expectedUid &&
        (requireStrict0700
            ? (status.Mode & PermissionBitsMask) == Mode0700
            : (status.Mode & GroupOrOtherWrite) == 0);

    private static bool IsSafeCachedRegularFile(FileStatus stat, uint expectedUid, long expectedSize) =>
        (stat.Mode & KindMask) == RegularKind &&
        stat.Links == 1 &&
        stat.Owner == expectedUid &&
        (stat.Mode & PermissionBitsMask) == Mode0600 &&
        stat.Size == expectedSize;

    private static byte[]? ReadZipEntryBounded(ZipArchiveEntry entry, int maxBytes)
    {
        if (entry.Length is < 0 or > int.MaxValue || entry.Length > maxBytes)
        {
            return null;
        }

        using var stream = entry.Open();
        using var buffer = new MemoryStream((int)Math.Min(entry.Length, maxBytes));
        var chunk = new byte[8192];
        long total = 0;
        while (true)
        {
            var read = stream.Read(chunk, 0, chunk.Length);
            if (read == 0) break;
            total += read;
            if (total > maxBytes) return null;
            buffer.Write(chunk, 0, read);
        }

        return total == entry.Length ? buffer.ToArray() : null;
    }

    private sealed class VerifiedFdReadStream(SafeFileHandle handle, long length) : Stream
    {
        private long _position;

        public override bool CanRead => true;
        public override bool CanSeek => true;
        public override bool CanWrite => false;
        public override long Length => length;

        public override long Position
        {
            get => _position;
            set
            {
                if (value < 0 || value > length)
                {
                    throw new ArgumentOutOfRangeException(nameof(value));
                }

                _position = value;
            }
        }

        public override int ReadByte()
        {
            Span<byte> one = stackalloc byte[1];
            return Read(one) == 1 ? one[0] : -1;
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            ValidateBufferArguments(buffer, offset, count);
            return Read(buffer.AsSpan(offset, count));
        }

        public override int Read(Span<byte> buffer)
        {
            var remaining = length - _position;
            if (remaining <= 0 || buffer.IsEmpty)
            {
                return 0;
            }

            var slice = buffer[..(int)Math.Min(buffer.Length, remaining)];
            var read = PRead(handle, slice, _position);
            _position += read;
            return read;
        }

        public override long Seek(long offset, SeekOrigin origin)
        {
            var next = origin switch
            {
                SeekOrigin.Begin => offset,
                SeekOrigin.Current => _position + offset,
                SeekOrigin.End => length + offset,
                _ => throw new ArgumentOutOfRangeException(nameof(origin)),
            };
            Position = next;
            return next;
        }

        public override void Flush() { }
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
