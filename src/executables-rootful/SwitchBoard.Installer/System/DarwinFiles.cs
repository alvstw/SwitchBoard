using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;
using SwitchBoard.Installer.Layout;
using SwitchBoard.Release;

namespace SwitchBoard.Installer.System;

// SECURITY INVARIANT: PRES-ROOT-PLACEMENT
// All mutations are relative to open directories. Never resolve "current" to read or update a release.
public abstract class DarwinFiles
{
    private const int Read = Native.CloseOnExec | Native.NonBlocking | Native.NoFollowAnywhere;
    private const int Folder = Read | Native.DirectoryOnly;
    private const int CreateExclusive = 0xA01 | Native.CloseOnExec | Native.NoFollow;
    private const int Missing = 2;
    private const int NotDirectory = 20;
    private const int Link = 62;
    private const int ExistsAlready = 17;

    protected DarwinFiles(string prefix)
    {
        RootPrefix = new InstallerLayout(prefix).RootPrefix;
    }

    public string RootPrefix { get; }
    public bool IsSandbox => RootPrefix.Length != 0;
    protected abstract (uint User, uint Group) Ownership(string user, string group);
    protected virtual void Record(string operation) { }

    private static int Number(SafeFileHandle handle) => (int)handle.DangerousGetHandle();
    private static SafeFileHandle Handle(int fd) => fd >= 0 ? new(fd, true) : throw Failure();
    private static IOException Failure() => new($"Filesystem operation refused (errno {Marshal.GetLastPInvokeError()}).");

    private static FileStatus Status(SafeFileHandle file)
    {
        if (Native.Status(Number(file), out var result) != 0)
        {
            throw Failure();
        }

        return result;
    }

    internal string PhysicalPath(string path) => CheckedPath(path);

    private static string ExpandKnownAlias(string path) =>
        // Only these system-owned aliases are expanded. No component supplied by a caller is resolved.
        path.StartsWith("/var/", StringComparison.OrdinalIgnoreCase) ||
        path.StartsWith("/tmp/", StringComparison.OrdinalIgnoreCase)
            ? "/private" + path : path;

    protected string CheckedPath(string path)
    {
        if (!Path.IsPathFullyQualified(path) || path != Path.GetFullPath(path) ||
            !path.StartsWith(RootPrefix + "/", StringComparison.Ordinal) || path.EndsWith('/'))
        {
            throw new IOException("Expected a canonical path inside the installation root.");
        }

        return ExpandKnownAlias(path);
    }

    private static string CheckedExternalPath(string path)
    {
        if (!Path.IsPathFullyQualified(path) || path != Path.GetFullPath(path) || path.EndsWith('/'))
        {
            throw new IOException("Expected a canonical file path.");
        }

        return ExpandKnownAlias(path);
    }

    private SafeFileHandle? DirectoryHandle(string path, bool create, bool writable)
    {
        var directory = Handle(Native.Open("/", Folder));
        try
        {
            var traversed = "";
            var sandbox = IsSandbox ? Path.GetDirectoryName(CheckedPath(RootPrefix + "/lock")) : null;
            foreach (var part in path.Split('/', StringSplitOptions.RemoveEmptyEntries))
            {
                traversed += "/" + part;
                var fd = Native.OpenAt(Number(directory), part, Folder);
                if (fd < 0 && Marshal.GetLastPInvokeError() == Missing)
                {
                    if (!create)
                    {
                        directory.Dispose();
                        return null;
                    }

                    if (sandbox is not null && traversed != sandbox &&
                        !traversed.StartsWith(sandbox + "/", StringComparison.Ordinal))
                    {
                        throw new DirectoryNotFoundException("Create the parent of the sandbox directory first.");
                    }

                    if (Native.MakeDirectory(Number(directory), part,
                        traversed == sandbox ? (ushort)Modes.PrivateDir : (ushort)Modes.PublicDir) != 0 &&
                        Marshal.GetLastPInvokeError() != ExistsAlready)
                    {
                        throw Failure();
                    }

                    fd = Native.OpenAt(Number(directory), part, Folder);
                }

                var child = Handle(fd);
                directory.Dispose();
                directory = child;
                if (!IsSandbox && writable)
                {
                    var status = Status(directory);
                    if (status.Owner != 0 || (status.Mode & 0x12) != 0)
                    {
                        throw new IOException("Refusing a non-root or writable installation parent.");
                    }
                }
            }

            return directory;
        }
        catch
        {
            directory.Dispose();
            throw;
        }
    }

    private SafeFileHandle? Parent(string path, bool writing = false) =>
        DirectoryHandle(Path.GetDirectoryName(CheckedPath(path))!, false, writing);

    public IDisposable AcquireLock()
    {
        if (!IsSandbox && Native.EffectiveUser() != 0)
        {
            throw new UnauthorizedAccessException("Run with sudo or use --sandbox-root.");
        }

        const int lockExclusiveNonBlocking = 2 | 4;
        const int interrupted = 4;
        var path = IsSandbox ? Path.GetDirectoryName(CheckedPath(RootPrefix + "/lock"))! : "/Library";
        var directory = DirectoryHandle(path, true, true)!;
        while (Native.Lock(Number(directory), lockExclusiveNonBlocking) != 0)
        {
            if (Marshal.GetLastPInvokeError() == interrupted)
            {
                continue;
            }

            directory.Dispose();
            throw new IOException("Another installation is in progress or the lock is unavailable.");
        }

        return new LockLease(directory);
    }

    private sealed class LockLease(SafeFileHandle handle) : IDisposable
    {
        private int _disposed;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
            {
                return;
            }

            try
            {
                // Explicit LOCK_UN clears the BSD flock on the open file description immediately,
                // even if a concurrent fork() momentarily inherited the O_CLOEXEC descriptor before exec().
                const int lockUnlock = 8;
                const int interrupted = 4;
                while (Native.Lock(Number(handle), lockUnlock) != 0 && Marshal.GetLastPInvokeError() == interrupted)
                {
                }
            }
            finally
            {
                handle.Dispose();
            }
        }
    }

    private void SetPermissions(SafeFileHandle file, int mode, string owner, string group)
    {
        var (uid, gid) = Ownership(owner, group);
        if ((!IsSandbox && Native.Chown(Number(file), uid, gid) != 0) ||
            Native.Chmod(Number(file), checked((ushort)mode)) != 0)
        {
            throw Failure();
        }

        var observed = Status(file);
        if ((observed.Mode & 0xFFF) != mode || (!IsSandbox && (observed.Owner != uid || observed.Group != gid)))
        {
            throw new IOException("Installed permissions differ from the requested permissions.");
        }
    }

    protected virtual void OnBeforeCreateDirectoryExclusive(string path) { }
    protected virtual void OnBeforeEnsureReleaseDirectory(string path) { }
    protected virtual void OnBeforePublishReleaseDirectory(string path, string tempDirectoryPath) { }
    protected virtual void OnBeforePublishStagedRelease(string releasesDirectory, string stagingName, string versionName) { }
    protected virtual void OnBeforeReadFile(string path) { }
    protected virtual void OnBeforePlaceFile(string path) { }
    protected virtual void OnBeforeReplacingRename(string path) { }
    protected virtual void OnBeforeRepairPermissions(string path) { }
    protected virtual void OnBeforeDeleteFile(string path) { }
    protected virtual void OnBeforeDeleteVerifiedReleaseFile(string versionName, string relativePath) { }

    public DirectoryIdentity CreateDirectoryExclusive(string path, int mode, string owner, string group)
    {
        var full = CheckedPath(path);
        OnBeforeCreateDirectoryExclusive(path);
        using var parent = DirectoryHandle(Path.GetDirectoryName(full)!, create: false, writable: true)
            ?? throw new DirectoryNotFoundException();
        var name = Path.GetFileName(full);
        if (Native.MakeDirectory(Number(parent), name, Modes.PrivateDir) != 0)
        {
            throw Failure();
        }

        using var directory = Handle(Native.OpenAt(Number(parent), name, Folder));
        SetPermissions(directory, mode, owner, group);
        var status = Status(directory);
        Record($"CreateDirectoryExclusive {Convert.ToString(mode, 8)} {owner}:{group} {path}");
        return new(status.Device, status.Inode);
    }

    public DirectoryIdentity? ReadDirectoryIdentity(string path)
    {
        var full = CheckedPath(path);
        using var parent = DirectoryHandle(Path.GetDirectoryName(full)!, create: false, writable: false);
        if (parent is null)
        {
            return null;
        }

        var fd = Native.OpenAt(Number(parent), Path.GetFileName(full), Folder);
        if (fd < 0)
        {
            if (Marshal.GetLastPInvokeError() == Missing)
            {
                return null;
            }

            throw Failure();
        }

        using var directory = Handle(fd);
        var status = Status(directory);
        return new(status.Device, status.Inode);
    }

    public FileIdentity? ReadFileIdentity(string path)
    {
        var full = CheckedPath(path);
        using var parent = DirectoryHandle(Path.GetDirectoryName(full)!, create: false, writable: false);
        if (parent is null)
        {
            return null;
        }

        var fd = Native.OpenAt(Number(parent), Path.GetFileName(full), Read);
        if (fd < 0)
        {
            if (Marshal.GetLastPInvokeError() == Missing)
            {
                return null;
            }

            throw Failure();
        }

        using var file = Handle(fd);
        var status = Status(file);
        if (!status.IsRegularFile || status.Links != 1)
        {
            throw new IOException("Expected one regular file without links.");
        }

        return new(status.Device, status.Inode);
    }

    // SECURITY INVARIANT: PRES-ROOT-PLACEMENT
    // Publish a completed private staging directory into its final version slot using RENAME_EXCL
    // so an independently created directory at the version slot is never replaced.
    public void PublishStagedReleaseExclusive(
        string releasesDirectory,
        string stagingName,
        string versionName,
        DirectoryIdentity expectedRoot)
    {
        var releasesFull = CheckedPath(releasesDirectory);
        if (string.IsNullOrWhiteSpace(stagingName) || stagingName.Contains('/') || stagingName is "." or ".." ||
            string.IsNullOrWhiteSpace(versionName) || versionName.Contains('/') || versionName is "." or "..")
        {
            throw new IOException("Expected single-segment staging and release names.");
        }

        OnBeforePublishStagedRelease(releasesDirectory, stagingName, versionName);

        using var releases = DirectoryHandle(releasesFull, create: false, writable: true)
            ?? throw new DirectoryNotFoundException();
        using var staged = Handle(Native.OpenAt(Number(releases), stagingName, Folder));
        var status = Status(staged);
        if (!IsOwnedDirectory(status) || status.Device != expectedRoot.Device || status.Inode != expectedRoot.Inode)
        {
            throw new IOException("Refusing to publish a staging directory whose identity or ownership changed.");
        }

        SetPermissions(staged, Modes.PublicDir, InstallerLayout.RootUser, InstallerLayout.WheelGroup);
        if (Native.RenameExclusiveAt(Number(releases), stagingName, Number(releases), versionName, Native.RenameExclusive) != 0)
        {
            throw Failure();
        }

        VerifyEntryIdentity(releases, versionName, (expectedRoot.Device, expectedRoot.Inode));
        Record($"PublishStagedReleaseExclusive {releasesDirectory}/{stagingName} -> {versionName}");
    }

    public void DeleteEmptyDirectoryIfIdentityMatches(string parentDirectory, string name, DirectoryIdentity expectedIdentity)
    {
        var parentFull = CheckedPath(parentDirectory);
        if (string.IsNullOrWhiteSpace(name) || name.Contains('/') || name is "." or "..")
        {
            throw new IOException("Expected a single-segment directory name.");
        }

        using var parent = DirectoryHandle(parentFull, create: false, writable: true);
        if (parent is null)
        {
            return;
        }

        var fd = Native.OpenAt(Number(parent), name, Folder);
        if (fd < 0)
        {
            if (Marshal.GetLastPInvokeError() == Missing)
            {
                return;
            }

            throw Failure();
        }

        using var directory = Handle(fd);
        var status = Status(directory);
        if (!IsOwnedDirectory(status) || status.Device != expectedIdentity.Device || status.Inode != expectedIdentity.Inode)
        {
            throw new IOException("Refusing to remove a directory whose identity changed.");
        }

        if (Native.UnlinkAt(Number(parent), name, Native.RemoveDirectory) != 0)
        {
            throw Failure();
        }

        Record($"DeleteEmptyDirectoryIfIdentityMatches {parentDirectory}/{name}");
    }

    public void EnsureDirectory(string path, int mode, string owner, string group)
    {
        var full = CheckedPath(path);
        using var parent = DirectoryHandle(Path.GetDirectoryName(full)!, true, true)!;
        var name = Path.GetFileName(full);
        var created = Native.MakeDirectory(Number(parent), name, Modes.PrivateDir) == 0;
        if (!created && Marshal.GetLastPInvokeError() != ExistsAlready)
        {
            throw Failure();
        }

        using var directory = Handle(Native.OpenAt(Number(parent), name, Folder));
        var layout = new InstallerLayout(RootPrefix);
        if (created || path != layout.LaunchDaemonsDir && path != layout.BinDir)
        {
            SetPermissions(directory, mode, owner, group);
        }

        Record($"EnsureDirectory {Convert.ToString(mode, 8)} {owner}:{group} {path}");
    }

    private SafeFileHandle? OpenIfPresent(string path, bool writing)
    {
        using var parent = Parent(path, writing);
        if (parent is null)
        {
            return null;
        }

        var fd = Native.OpenAt(Number(parent), Path.GetFileName(path), Read);
        return fd < 0 && Marshal.GetLastPInvokeError() == Missing ? null : Handle(fd);
    }

    public bool Exists(string path)
    {
        using var opened = OpenIfPresent(path, writing: false);
        return opened is not null;
    }

    public void EnsurePrivateFileIfPresent(string path)
    {
        // Restrict the open inode without copying or replacing a journal that Root may be updating.
        using var file = OpenIfPresent(path, writing: true);
        if (file is null)
        {
            return;
        }

        var status = Status(file);
        if (!status.IsRegularFile || status.Links != 1 ||
            !IsSandbox && (status.Owner != 0 || (status.Mode & 0x12) != 0))
        {
            throw new IOException("Refusing an unsafe private state file.");
        }

        if ((status.Mode & 0xFFF) != Modes.PrivateFile || !IsSandbox && status.Group != 0)
        {
            SetPermissions(file, Modes.PrivateFile, InstallerLayout.RootUser, InstallerLayout.WheelGroup);
            Record($"EnsurePrivateFile {Convert.ToString(Modes.PrivateFile, 8)} {InstallerLayout.RootUser}:{InstallerLayout.WheelGroup} {path}");
        }
    }

    private bool HasExactPermissions(FileStatus status, int mode, string owner, string group)
    {
        var (uid, gid) = Ownership(owner, group);
        return status.IsRegularFile && status.Links == 1 && (status.Mode & 0xFFF) == mode &&
            (IsSandbox || status.Owner == uid && status.Group == gid);
    }

    public bool HasPermissions(string path, int mode, string owner, string group)
    {
        using var parent = Parent(path, true) ?? throw new DirectoryNotFoundException();
        using var file = Handle(Native.OpenAt(Number(parent), Path.GetFileName(path), Read));
        return HasExactPermissions(Status(file), mode, owner, group);
    }

    public byte[] ReadFileBounded(string path, int maxBytes)
    {
        OnBeforeReadFile(path);
        var layout = new InstallerLayout(RootPrefix);
        var owned = !IsSandbox && (path.StartsWith(layout.BaseDir + "/", StringComparison.Ordinal) ||
            path.StartsWith(layout.LaunchDaemonsDir + "/", StringComparison.Ordinal));
        using var parent = Parent(path, owned) ?? throw new DirectoryNotFoundException();
        using var file = Handle(Native.OpenAt(Number(parent), Path.GetFileName(path), Read));
        if (owned)
        {
            var status = Status(file);
            if (status.Owner != 0 || (status.Mode & 0x12) != 0)
            {
                throw new IOException("Refusing a writable or non-root installation file.");
            }
        }

        return ReadBounded(file, maxBytes);
    }

    // SECURITY INVARIANT: PRES-ROOT-PLACEMENT
    // External release inputs may live outside a sandbox root, but are opened strictly read-only with
    // O_NOFOLLOW_ANY and bounded single-link regular-file validation. All writes remain confined to RootPrefix.
    public byte[] ReadExternalInputBounded(string path, int maxBytes)
    {
        var full = CheckedExternalPath(path);
        using var parent = DirectoryHandle(Path.GetDirectoryName(full)!, create: false, writable: false)
            ?? throw new DirectoryNotFoundException();
        using var file = Handle(Native.OpenAt(Number(parent), Path.GetFileName(full), Read));
        return ReadBounded(file, maxBytes);
    }

    public bool IsExternalRegularFile(string path)
    {
        var full = CheckedExternalPath(path);
        using var parent = DirectoryHandle(Path.GetDirectoryName(full)!, create: false, writable: false);
        if (parent is null)
        {
            return false;
        }

        var fd = Native.OpenAt(Number(parent), Path.GetFileName(full), Read);
        if (fd < 0)
        {
            var err = Marshal.GetLastPInvokeError();
            if (err is Missing or NotDirectory)
            {
                return false;
            }

            throw Failure();
        }

        using var file = Handle(fd);
        return Status(file).IsRegularFile;
    }

    internal static byte[] ReadBounded(SafeFileHandle file, int maxBytes)
    {
        var status = Status(file);
        if (!status.IsRegularFile || status.Links != 1 || status.Size < 0 || status.Size > maxBytes)
        {
            throw new IOException("Expected one bounded regular file without links.");
        }

        var bytes = new byte[status.Size];
        var offset = 0;
        while (offset < bytes.Length)
        {
            var count = Native.ReadAt(file, bytes.AsSpan(offset), offset);
            if (count == 0)
            {
                throw new EndOfStreamException();
            }

            offset += count;
        }

        if (Status(file).Size != offset)
        {
            throw new IOException("The input changed while being read.");
        }

        return bytes;
    }

    public bool HasOwnedPrivateDirectory(string path)
    {
        var full = CheckedPath(path);
        using var directory = DirectoryHandle(full, create: false, writable: false);
        return directory is not null && IsOwnedDirectory(Status(directory), requirePrivate: true);
    }

    public void PlaceFileAtomically(string path, ReadOnlySpan<byte> content, int mode, string owner, string group)
    {
        OnBeforePlaceFile(path);
        using var parent = Parent(path, true) ?? throw new DirectoryNotFoundException();
        PlaceFileInDirectory(parent, path, Path.GetFileName(path), content, mode, owner, group, exclusive: false, beforeExclusiveRename: null);
    }

    public DirectoryIdentity EnsureReleaseDirectory(
        string releasesDirectory,
        string entryName,
        DirectoryIdentity expectedRootIdentity,
        string relativeDirectory,
        int mode,
        string owner,
        string group,
        Action<DirectoryIdentity>? beforeExclusiveRename = null,
        IReadOnlyList<DirectoryIdentity>? expectedAncestorIdentities = null)
    {
        if (string.IsNullOrWhiteSpace(entryName) || entryName.Contains('/') || entryName is "." or "..")
        {
            throw new IOException("Invalid release directory entry name.");
        }

        var segments = ValidateReleaseDirectorySegments(relativeDirectory);
        if (expectedAncestorIdentities is not null && expectedAncestorIdentities.Count != segments.Length - 1)
        {
            throw new IOException($"Expected {segments.Length - 1} ancestor directory identities for '{relativeDirectory}'.");
        }

        var fullTargetPath = $"{releasesDirectory}/{entryName}/{relativeDirectory}";
        OnBeforeEnsureReleaseDirectory(fullTargetPath);

        using var releasesHandle = DirectoryHandle(CheckedPath(releasesDirectory), create: false, writable: !IsSandbox)
            ?? throw new DirectoryNotFoundException();
        var rootFd = Native.OpenAt(Number(releasesHandle), entryName, Folder);
        if (rootFd < 0)
        {
            throw Failure();
        }

        using var rootHandle = Handle(rootFd);
        var rootStatus = Status(rootHandle);
        if (!IsOwnedDirectory(rootStatus, requirePrivate: false) ||
            new DirectoryIdentity(rootStatus.Device, rootStatus.Inode) != expectedRootIdentity)
        {
            throw new IOException($"Refusing to create directory '{relativeDirectory}' because release directory '{entryName}' identity does not match provenance.");
        }

        var current = rootHandle;
        var ownedCurrent = false;
        DirectoryIdentity? createdId = null;
        try
        {
            for (var i = 0; i < segments.Length - 1; i++)
            {
                var segment = segments[i];
                var childFd = Native.OpenAt(Number(current), segment, Folder);
                if (childFd < 0)
                {
                    throw Failure();
                }

                var child = Handle(childFd);
                if (ownedCurrent)
                {
                    current.Dispose();
                }

                current = child;
                ownedCurrent = true;
                var segStatus = Status(current);
                if (!IsOwnedDirectory(segStatus, requirePrivate: false))
                {
                    throw new IOException($"Refusing to traverse '{relativeDirectory}' through directory with unexpected ownership or permissions.");
                }

                if (expectedAncestorIdentities is not null &&
                    new DirectoryIdentity(segStatus.Device, segStatus.Inode) != expectedAncestorIdentities[i])
                {
                    throw new IOException($"Refusing to create directory '{relativeDirectory}' because ancestor directory '{segment}' identity does not match provenance.");
                }
            }

            var leafName = segments[^1];
            var tempName = ".install-dir-" + Guid.NewGuid().ToString("N");
            if (Native.MakeDirectory(Number(current), tempName, Modes.PrivateDir) != 0)
            {
                throw Failure();
            }

            var parentPath = segments.Length == 1
                ? $"{releasesDirectory}/{entryName}"
                : $"{releasesDirectory}/{entryName}/{string.Join('/', segments[..^1])}";
            var tempPath = $"{parentPath}/{tempName}";
            try
            {
                using (var tempHandle = Handle(Native.OpenAt(Number(current), tempName, Folder)))
                {
                    SetPermissions(tempHandle, mode, owner, group);
                    var createdStatus = Status(tempHandle);
                    createdId = new(createdStatus.Device, createdStatus.Inode);
                }

                beforeExclusiveRename?.Invoke(createdId.Value);
                OnBeforePublishReleaseDirectory(fullTargetPath, tempPath);

                if (Native.RenameExclusiveAt(Number(current), tempName, Number(current), leafName, Native.RenameExclusive) != 0)
                {
                    throw Marshal.GetLastPInvokeError() == ExistsAlready
                        ? new IOException($"Refusing to reuse existing subdirectory '{relativeDirectory}' inside '{entryName}'.")
                        : Failure();
                }
            }
            catch
            {
                try
                {
                    if (createdId is { } id)
                    {
                        VerifyEntryIdentity(current, tempName, (id.Device, id.Inode));
                    }

                    Native.UnlinkAt(Number(current), tempName, Native.RemoveDirectory);
                }
                catch
                {
                }

                throw;
            }
        }
        finally
        {
            if (ownedCurrent)
            {
                current.Dispose();
            }
        }

        Record($"EnsureDirectory {Convert.ToString(mode, 8)} {owner}:{group} {fullTargetPath}");
        return createdId.Value;
    }

    public void PlaceReleaseFile(
        string releasesDirectory,
        string entryName,
        DirectoryIdentity expectedRootIdentity,
        string relativePath,
        ReadOnlySpan<byte> content,
        int mode,
        string owner,
        string group,
        bool exclusive,
        Action<FileIdentity>? beforeExclusiveRename = null,
        DirectoryIdentity? expectedParentIdentity = null,
        FileIdentity? expectedExistingFileIdentity = null)
    {
        if (string.IsNullOrWhiteSpace(entryName) || entryName.Contains('/') || entryName is "." or "..")
        {
            throw new IOException("Invalid release file placement target.");
        }

        var (dirSegments, fileName, topLevel) = ValidateReleaseFileRelativePath(relativePath);
        var path = $"{releasesDirectory}/{entryName}/{relativePath}";
        OnBeforePlaceFile(path);

        using var releasesHandle = DirectoryHandle(CheckedPath(releasesDirectory), create: false, writable: !IsSandbox)
            ?? throw new DirectoryNotFoundException();
        var rootFd = Native.OpenAt(Number(releasesHandle), entryName, Folder);
        if (rootFd < 0)
        {
            throw Failure();
        }

        using var rootHandle = Handle(rootFd);
        var rootStatus = Status(rootHandle);
        if (!IsOwnedDirectory(rootStatus, requirePrivate: false) ||
            new DirectoryIdentity(rootStatus.Device, rootStatus.Inode) != expectedRootIdentity)
        {
            throw new IOException($"Refusing to place '{relativePath}' because release directory '{entryName}' identity does not match provenance.");
        }

        var current = rootHandle;
        var ownedCurrent = false;
        try
        {
            FileStatus leafDirStatus = default;
            for (var i = 0; i < dirSegments.Length; i++)
            {
                var childFd = Native.OpenAt(Number(current), dirSegments[i], Folder);
                if (childFd < 0)
                {
                    throw Failure();
                }

                var child = Handle(childFd);
                if (ownedCurrent)
                {
                    current.Dispose();
                }

                current = child;
                ownedCurrent = true;
                leafDirStatus = Status(current);
                var requirePrivate = i == 0 && topLevel is "engine" or "launchd";
                if (!IsOwnedDirectory(leafDirStatus, requirePrivate))
                {
                    throw new IOException($"Refusing to place '{fileName}' inside a directory with unexpected ownership or permissions.");
                }
            }

            if (expectedParentIdentity is { } expectedParent &&
                new DirectoryIdentity(leafDirStatus.Device, leafDirStatus.Inode) != expectedParent)
            {
                throw new IOException($"Refusing to place '{relativePath}' because its parent directory identity changed.");
            }

            if (!exclusive && expectedExistingFileIdentity is { } expectedFileId)
            {
                VerifyExistingFileIdentityInDirectory(current, fileName, relativePath, expectedFileId);
            }

            PlaceFileInDirectory(current, path, fileName, content, mode, owner, group, exclusive, beforeExclusiveRename, expectedExistingFileIdentity);
        }
        finally
        {
            if (ownedCurrent)
            {
                current.Dispose();
            }
        }
    }

    // SECURITY INVARIANT: PRES-ROOT-PLACEMENT
    // Verify a release file relative to its open release-root and parent directory descriptors, and when
    // repairing permissions, apply fchown/fchmod directly to the verified open regular-file descriptor
    // (never renaming over a pathname) with pre- and post-repair root, directory, file-identity, and
    // content-digest checks so concurrent replacements of the release, parent directory, or leaf survive.
    public byte[] VerifyReleaseFile(
        string releasesDirectory,
        string entryName,
        DirectoryIdentity? expectedRootIdentity,
        string relativePath,
        int maxBytes,
        int requiredMode,
        string owner,
        string group,
        Action<byte[]> validateContent,
        bool repairPermissions,
        DirectoryIdentity? expectedParentIdentity = null,
        FileIdentity? expectedFileIdentity = null)
    {
        if (string.IsNullOrWhiteSpace(entryName) || entryName.Contains('/') || entryName is "." or "..")
        {
            throw new IOException("Invalid release file verification target.");
        }

        var (dirSegments, fileName, topLevel) = ValidateReleaseFileRelativePath(relativePath);
        var path = $"{releasesDirectory}/{entryName}/{relativePath}";
        OnBeforeReadFile(path);

        using var releasesHandle = DirectoryHandle(CheckedPath(releasesDirectory), create: false, writable: !IsSandbox)
            ?? throw new DirectoryNotFoundException();
        var rootFd = Native.OpenAt(Number(releasesHandle), entryName, Folder);
        if (rootFd < 0)
        {
            throw Failure();
        }

        using var rootHandle = Handle(rootFd);
        var rootStatus = Status(rootHandle);
        var observedRootId = new DirectoryIdentity(rootStatus.Device, rootStatus.Inode);
        if (!IsOwnedDirectory(rootStatus, requirePrivate: false) ||
            (expectedRootIdentity is { } expectedRoot && observedRootId != expectedRoot))
        {
            throw new IOException($"Refusing to verify '{relativePath}' because release directory '{entryName}' identity does not match provenance.");
        }

        var dirIdentities = new DirectoryIdentity[dirSegments.Length];
        var current = rootHandle;
        var ownedCurrent = false;
        try
        {
            for (var i = 0; i < dirSegments.Length; i++)
            {
                var childFd = Native.OpenAt(Number(current), dirSegments[i], Folder);
                if (childFd < 0)
                {
                    throw Failure();
                }

                var child = Handle(childFd);
                if (ownedCurrent)
                {
                    current.Dispose();
                }

                current = child;
                ownedCurrent = true;
                var segStatus = Status(current);
                var requirePrivate = i == 0 && topLevel is "engine" or "launchd";
                if (!IsOwnedDirectory(segStatus, requirePrivate))
                {
                    throw new IOException($"Refusing to verify '{relativePath}' inside a directory with unexpected ownership or permissions.");
                }

                dirIdentities[i] = new(segStatus.Device, segStatus.Inode);
            }

            if (expectedParentIdentity is { } expectedParent && dirIdentities[^1] != expectedParent)
            {
                throw new IOException($"Refusing to verify '{relativePath}' because its parent directory identity does not match provenance.");
            }

            using var file = Handle(Native.OpenAt(Number(current), fileName, Read));
            var fileStatus = Status(file);
            if (!IsSandbox && (fileStatus.Owner != 0 || (fileStatus.Mode & 0x12) != 0))
            {
                throw new IOException("Refusing a writable or non-root installation file.");
            }

            if (expectedFileIdentity is { } requiredFileId &&
                new FileIdentity(fileStatus.Device, fileStatus.Inode) != requiredFileId)
            {
                throw new IOException($"Refusing to verify '{relativePath}' because its file identity does not match provenance.");
            }

            var bytes = ReadBounded(file, maxBytes);
            validateContent(bytes);

            if (HasExactPermissions(fileStatus, requiredMode, owner, group))
            {
                return bytes;
            }

            if (!repairPermissions)
            {
                throw new IOException(topLevel == "dashboard"
                    ? "Unexpected dashboard asset permissions. Run repair."
                    : "Unexpected executable permissions. Run repair.");
            }

            if (expectedRootIdentity is not { } repairRootId)
            {
                throw new IOException($"Missing expected directory identity for repairing '{relativePath}' in release '{entryName}'.");
            }

            var expectedFileId = new FileIdentity(fileStatus.Device, fileStatus.Inode);
            var expectedSha = Convert.ToHexStringLower(SHA256.HashData(bytes));
            OnBeforeRepairPermissions(path);
            VerifyReleasePathIdentities(
                releasesDirectory,
                entryName,
                repairRootId,
                dirSegments,
                dirIdentities,
                fileName,
                topLevel,
                expectedFileId);

            SetPermissions(file, requiredMode, owner, group);
            var postStatus = Status(file);
            if (!HasExactPermissions(postStatus, requiredMode, owner, group) ||
                postStatus.Size != bytes.Length)
            {
                throw new IOException($"Release file '{relativePath}' changed during permission repair.");
            }

            VerifyReleasePathIdentities(
                releasesDirectory,
                entryName,
                repairRootId,
                dirSegments,
                dirIdentities,
                fileName,
                topLevel,
                expectedFileId,
                expectedPostRepair: (requiredMode, owner, group, bytes.Length, maxBytes, expectedSha));

            Record($"RepairReleaseFilePermissions {Convert.ToString(requiredMode, 8)} {owner}:{group} {path}");
            return bytes;
        }
        finally
        {
            if (ownedCurrent)
            {
                current.Dispose();
            }
        }
    }

    private void VerifyReleasePathIdentities(
        string releasesDirectory,
        string entryName,
        DirectoryIdentity expectedRootIdentity,
        string[] dirSegments,
        DirectoryIdentity[] expectedDirIdentities,
        string fileName,
        string topLevel,
        FileIdentity expectedFileIdentity,
        (int Mode, string Owner, string Group, long Size, int MaxBytes, string Sha256Hex)? expectedPostRepair = null)
    {
        using var releasesHandle = DirectoryHandle(CheckedPath(releasesDirectory), create: false, writable: !IsSandbox)
            ?? throw new DirectoryNotFoundException();
        var rootFd = Native.OpenAt(Number(releasesHandle), entryName, Folder);
        if (rootFd < 0)
        {
            throw new IOException($"Release directory '{entryName}' disappeared during permission repair.");
        }

        using var rootHandle = Handle(rootFd);
        var rootStatus = Status(rootHandle);
        if (!IsOwnedDirectory(rootStatus, requirePrivate: false) ||
            new DirectoryIdentity(rootStatus.Device, rootStatus.Inode) != expectedRootIdentity)
        {
            throw new IOException($"Refusing to repair permissions because release directory '{entryName}' identity does not match provenance.");
        }

        var current = rootHandle;
        var ownedCurrent = false;
        try
        {
            for (var i = 0; i < dirSegments.Length; i++)
            {
                var childFd = Native.OpenAt(Number(current), dirSegments[i], Folder);
                if (childFd < 0)
                {
                    throw new IOException($"Release subdirectory '{dirSegments[i]}' disappeared during permission repair.");
                }

                var child = Handle(childFd);
                if (ownedCurrent)
                {
                    current.Dispose();
                }

                current = child;
                ownedCurrent = true;
                var segStatus = Status(current);
                var requirePrivate = i == 0 && topLevel is "engine" or "launchd";
                if (!IsOwnedDirectory(segStatus, requirePrivate) ||
                    new DirectoryIdentity(segStatus.Device, segStatus.Inode) != expectedDirIdentities[i])
                {
                    throw new IOException($"Refusing to repair permissions because directory '{dirSegments[i]}' identity changed.");
                }
            }

            var fileFd = Native.OpenAt(Number(current), fileName, Read);
            if (fileFd < 0)
            {
                throw new IOException($"Release file '{fileName}' disappeared during permission repair.");
            }

            using var fileHandle = Handle(fileFd);
            var fileStatus = Status(fileHandle);
            if (!fileStatus.IsRegularFile || fileStatus.Links != 1 ||
                new FileIdentity(fileStatus.Device, fileStatus.Inode) != expectedFileIdentity)
            {
                throw new IOException($"Refusing to repair permissions because file '{fileName}' identity changed.");
            }

            if (expectedPostRepair is { } post &&
                (!HasExactPermissions(fileStatus, post.Mode, post.Owner, post.Group) ||
                 fileStatus.Size != post.Size ||
                 !string.Equals(HashOpenFile(fileHandle, fileStatus.Size, post.MaxBytes), post.Sha256Hex, StringComparison.Ordinal)))
            {
                throw new IOException($"Release file '{fileName}' changed during permission repair.");
            }
        }
        finally
        {
            if (ownedCurrent)
            {
                current.Dispose();
            }
        }
    }

    private static string[] ValidateReleaseDirectorySegments(string relativeDirectory)
    {
        if (string.IsNullOrWhiteSpace(relativeDirectory) || relativeDirectory.StartsWith('/') || relativeDirectory.EndsWith('/'))
        {
            throw new IOException("Invalid release subdirectory path.");
        }

        var segments = relativeDirectory.Split('/');
        if (segments.Length is < 1 or > 61 || segments[0] is not ("bin" or "engine" or "launchd" or "dashboard") ||
            (segments.Length > 1 && segments[0] != "dashboard"))
        {
            throw new IOException($"Unexpected release subdirectory '{relativeDirectory}'.");
        }

        foreach (var segment in segments)
        {
            if (string.IsNullOrWhiteSpace(segment) || segment.StartsWith('.') || segment.Contains("..", StringComparison.Ordinal))
            {
                throw new IOException($"Invalid release directory segment '{segment}'.");
            }
        }

        return segments;
    }

    private static (string[] DirSegments, string FileName, string TopLevel) ValidateReleaseFileRelativePath(string relativePath)
    {
        if (string.IsNullOrWhiteSpace(relativePath) || relativePath.StartsWith('/') || relativePath.EndsWith('/'))
        {
            throw new IOException("Invalid release file relative path.");
        }

        var segments = relativePath.Split('/');
        if (segments.Length is < 2 or > 62)
        {
            throw new IOException("Invalid release file relative path depth.");
        }

        var topLevel = segments[0];
        var fileName = segments[^1];
        if (string.IsNullOrWhiteSpace(fileName) || fileName.StartsWith('.') || fileName.Contains("..", StringComparison.Ordinal))
        {
            throw new IOException("Invalid release file name.");
        }

        var dirSegments = segments[..^1];
        ValidateReleaseDirectorySegments(string.Join('/', dirSegments));

        switch (topLevel)
        {
            case "bin":
                if (segments.Length != 2 || fileName is not ("switchboard-root" or "switchboard-daemon" or "switchboard" or "switchboard-installer"))
                {
                    throw new IOException("Unexpected binary filename for release file placement.");
                }

                break;
            case "engine":
                var isValidEngine = fileName == "mihomo" ||
                    (fileName.StartsWith("override-", StringComparison.Ordinal) &&
                     fileName.Length == 9 + 64 && IsLowerHex(fileName.AsSpan(9)));
                if (segments.Length != 2 || !isValidEngine)
                {
                    throw new IOException("Unexpected engine filename for release file placement.");
                }

                break;
            case "launchd":
                if (segments.Length != 2 || fileName is not ("com.switchboard.root.plist" or "com.switchboard.daemon.plist"))
                {
                    throw new IOException("Unexpected launchd plist filename for release file placement.");
                }

                break;
            case "dashboard":
                break;
            default:
                throw new IOException("Unexpected release file subtree.");
        }

        return (dirSegments, fileName, topLevel);
    }

    private static void VerifyExistingFileIdentityInDirectory(
        SafeFileHandle parent,
        string fileName,
        string displayName,
        FileIdentity expectedFileIdentity)
    {
        var existingFd = Native.OpenAt(Number(parent), fileName, Read);
        if (existingFd < 0)
        {
            throw new IOException($"Refusing to replace '{displayName}' because the verified destination file disappeared.");
        }

        using var existingHandle = Handle(existingFd);
        var existingStatus = Status(existingHandle);
        if (!existingStatus.IsRegularFile || existingStatus.Links != 1 ||
            new FileIdentity(existingStatus.Device, existingStatus.Inode) != expectedFileIdentity)
        {
            throw new IOException($"Refusing to replace '{displayName}' because its file identity changed.");
        }
    }

    private void PlaceFileInDirectory(
        SafeFileHandle parent,
        string path,
        string targetName,
        ReadOnlySpan<byte> content,
        int mode,
        string owner,
        string group,
        bool exclusive,
        Action<FileIdentity>? beforeExclusiveRename,
        FileIdentity? expectedExistingFileIdentity = null)
    {
        var fd = Number(parent);
        var temp = ".install-" + Guid.NewGuid().ToString("N");
        using var file = Handle(Native.CreateAt(fd, temp, CreateExclusive, Modes.PrivateFile, 0, 0, 0, 0, Modes.PrivateFile));
        try
        {
            RandomAccess.Write(file, content, 0);
            SetPermissions(file, mode, owner, group);
            RandomAccess.FlushToDisk(file);
            if (exclusive && beforeExclusiveRename is not null)
            {
                var tempStatus = Status(file);
                beforeExclusiveRename(new(tempStatus.Device, tempStatus.Inode));
            }

            if (!exclusive && expectedExistingFileIdentity is { } expectedFileId)
            {
                OnBeforeReplacingRename(path);
                VerifyExistingFileIdentityInDirectory(parent, targetName, targetName, expectedFileId);
            }

            var renamed = exclusive
                ? Native.RenameExclusiveAt(fd, temp, fd, targetName, Native.RenameExclusive) == 0
                : Native.Rename(fd, temp, fd, targetName) == 0;
            if (!renamed)
            {
                throw exclusive && Marshal.GetLastPInvokeError() == ExistsAlready
                    ? new IOException($"Refusing to overwrite an existing file at '{targetName}'.")
                    : Failure();
            }
        }
        catch
        {
            Native.UnlinkAt(fd, temp, 0);
            throw;
        }

        Record($"{(exclusive ? "PlaceFileExclusively" : "PlaceFileAtomically")} {Convert.ToString(mode, 8)} {owner}:{group} {path}");
    }

    public string? ReadLink(string path)
    {
        using var parent = Parent(path);
        if (parent is null)
        {
            return null;
        }

        Span<byte> buffer = stackalloc byte[1024];
        var size = Native.ReadLink(Number(parent), Path.GetFileName(path), buffer, (nuint)buffer.Length);
        if (size < 0 && Marshal.GetLastPInvokeError() == Missing)
        {
            return null;
        }

        return size > 0 && size < buffer.Length ? Encoding.UTF8.GetString(buffer[..(int)size]) : throw Failure();
    }

    // SECURITY INVARIANT: PRES-ROOT-PLACEMENT
    // Compare both normalized paths and opened Darwin (device, inode) identities so macOS firmlinks
    // (such as /System/Volumes/Data/Library and /System/Volumes/Data/private/tmp), /tmp and /var
    // aliases, and case-insensitive APFS spellings cannot bypass source/target disjointness, even when
    // the managed leaf directory does not exist yet (inverse containment against existing ancestors).
    public bool ExternalPathOverlapsDirectory(string managedDirectory, string externalPath)
    {
        if (string.IsNullOrWhiteSpace(externalPath))
        {
            return false;
        }

        var managedFull = CheckedPath(managedDirectory);
        if (string.Equals(externalPath, "/", StringComparison.Ordinal))
        {
            return true;
        }

        var externalFull = CheckedExternalPath(externalPath);
        if (PathsOverlapLexically(managedFull, externalFull))
        {
            return true;
        }

        var managedAncestors = WalkDirectoryIdentities(managedFull, out var managedId);
        return WalkExternalOverlaps(externalFull, managedId, managedAncestors);
    }

    protected virtual void OnBeforeQuarantinedRemoval(string quarantinedPath) { }
    protected virtual void OnAfterValidateBeforeUnlink(string quarantinedPath, string relativePath, bool isDirectory) { }

    // SECURITY INVARIANT: PRES-ROOT-PLACEMENT
    // Validate a recorded release directory against its recorded root (device, inode), exact allowed
    // relative file inventory, and SHA-256 digests, persist its validated (device, inode, size, sha256)
    // inventory before isolating via 0700 + atomic RENAME_EXCL into a private quarantine name, and refuse
    // any missing-identity, modified, or replaced entry detected before quarantine, during validation/hashing,
    // or across crash-resumed retries.
    public void QuarantineAndDeleteRecordedRelease(
        string releasesDirectory,
        string entryName,
        string quarantineName,
        DirectoryIdentity expectedRoot,
        IReadOnlyList<RecordedAllowedFile> allowedFiles,
        bool requireSignedCorePayload = false,
        PinnedReleaseInventory? pinnedInventory = null,
        Action<string, PinnedReleaseInventory>? beforeQuarantine = null,
        IReadOnlyList<RecordedDirectoryEntry>? allowedDirectories = null,
        bool allowTempInstallDirs = false)
    {
        var releasesFull = CheckedPath(releasesDirectory);
        if (string.IsNullOrWhiteSpace(entryName) || entryName.Contains('/') || entryName is "." or ".." ||
            string.IsNullOrWhiteSpace(quarantineName) || quarantineName.Contains('/') || quarantineName is "." or "..")
        {
            throw new IOException("Expected single-segment release and quarantine names.");
        }

        using var releases = DirectoryHandle(releasesFull, create: false, writable: true);
        if (releases is null)
        {
            return;
        }

        var fd = Native.OpenAt(Number(releases), entryName, Folder);
        if (fd < 0)
        {
            if (Marshal.GetLastPInvokeError() == Missing)
            {
                return;
            }

            throw Failure();
        }

        using var root = Handle(fd);
        var rootStatus = Status(root);
        if (!IsOwnedDirectory(rootStatus))
        {
            throw new IOException("Refusing a non-root or writable release directory.");
        }

        var rootIdentity = (rootStatus.Device, rootStatus.Inode);
        if (rootStatus.Device != expectedRoot.Device || rootStatus.Inode != expectedRoot.Inode)
        {
            throw new IOException("Refusing to remove a release directory whose filesystem identity does not match the installer record.");
        }

        var (allowedDirs, allowedFileDigests) = BuildInventoryAllowlist(allowedFiles, allowedDirectories);
        Dictionary<string, (int Device, ulong Inode)> validatedDirs;
        Dictionary<string, (int Device, ulong Inode, long Size, string Sha256Hex)> validatedFiles;
        if (pinnedInventory is null)
        {
            validatedDirs = new Dictionary<string, (int Device, ulong Inode)>(StringComparer.Ordinal);
            validatedFiles = new Dictionary<string, (int Device, ulong Inode, long Size, string Sha256Hex)>(StringComparer.Ordinal);
            var budget = allowedFileDigests.Count + allowedDirs.Count + 256;
            ValidateInventoryTree(root, "", depth: 0, allowedDirs, allowedFileDigests, validatedDirs, validatedFiles, allowTempInstallDirs, ref budget);

            if (requireSignedCorePayload && !CoreSignedPayloadsPresent(validatedFiles))
            {
                throw new IOException("Refusing to remove retired release directory missing signed core binaries.");
            }

            var captured = new PinnedReleaseInventory(
                CompactValidatedDirectories(validatedDirs),
                validatedFiles
                    .OrderBy(pair => pair.Key, StringComparer.Ordinal)
                    .Select(pair => new RecordedFileEntry(pair.Key, pair.Value.Device, pair.Value.Inode, pair.Value.Size, pair.Value.Sha256Hex))
                    .ToArray());
            beforeQuarantine?.Invoke(quarantineName, captured);
        }
        else
        {
            validatedDirs = ExpandPinnedDirectories(pinnedInventory.Directories);
            validatedFiles = pinnedInventory.Files.ToDictionary(
                entry => entry.RelativePath,
                entry => (entry.Device, entry.Inode, entry.Size, entry.Sha256Hex),
                StringComparer.Ordinal);
            var verifyBudget = validatedDirs.Count + validatedFiles.Count + 64;
            VerifyTreeMatchesPinnedInventory(root, "", depth: 0, validatedDirs, validatedFiles, ref verifyBudget);
        }

        if (!IsSandbox && Native.Chmod(Number(root), Modes.PrivateDir) != 0)
        {
            throw Failure();
        }

        if (!string.Equals(entryName, quarantineName, StringComparison.Ordinal))
        {
            VerifyEntryIdentity(releases, entryName, rootIdentity);
            if (Native.RenameExclusiveAt(Number(releases), entryName, Number(releases), quarantineName, Native.RenameExclusive) != 0)
            {
                throw Failure();
            }

            VerifyEntryIdentity(releases, quarantineName, rootIdentity);
        }

        var quarantinedPath = releasesDirectory + "/" + quarantineName;
        OnBeforeQuarantinedRemoval(quarantinedPath);

        var removalBudget = validatedDirs.Count + validatedFiles.Count + 64;
        RemoveValidatedInventoryTree(root, quarantinedPath, "", depth: 0, validatedDirs, validatedFiles, ref removalBudget);
        VerifyEntryIdentity(releases, quarantineName, rootIdentity);
        if (Native.UnlinkAt(Number(releases), quarantineName, Native.RemoveDirectory) != 0)
        {
            throw Failure();
        }

        Record($"QuarantineAndDeleteRecordedRelease {releasesDirectory}/{entryName} -> {quarantineName}");
    }

    private static RecordedDirectoryEntry[] CompactValidatedDirectories(
        Dictionary<string, (int Device, ulong Inode)> validatedDirs)
    {
        var ordered = validatedDirs
            .OrderBy(pair => pair.Key.Count(c => c == '/'))
            .ThenBy(pair => pair.Key, StringComparer.Ordinal)
            .ToArray();
        var indices = new Dictionary<string, int>(ordered.Length, StringComparer.Ordinal);
        var compact = new RecordedDirectoryEntry[ordered.Length];
        for (var i = 0; i < ordered.Length; i++)
        {
            var (path, (device, inode)) = ordered[i];
            var slash = path.LastIndexOf('/');
            var parentIndex = slash < 0 ? -1 : indices[path[..slash]];
            var name = slash < 0 ? path : path[(slash + 1)..];
            indices[path] = i;
            compact[i] = new(parentIndex, name, device, inode);
        }

        return compact;
    }

    private static Dictionary<string, (int Device, ulong Inode)> ExpandPinnedDirectories(
        IReadOnlyList<RecordedDirectoryEntry> entries)
    {
        var paths = new string[entries.Count];
        var expanded = new Dictionary<string, (int Device, ulong Inode)>(entries.Count, StringComparer.Ordinal);
        for (var i = 0; i < entries.Count; i++)
        {
            var entry = entries[i];
            var path = entry.ParentIndex < 0 ? entry.Name : paths[entry.ParentIndex] + "/" + entry.Name;
            paths[i] = path;
            expanded[path] = (entry.Device, entry.Inode);
        }

        return expanded;
    }

    private static bool CoreSignedPayloadsPresent(
        Dictionary<string, (int Device, ulong Inode, long Size, string Sha256Hex)> validatedFiles) =>
        validatedFiles.ContainsKey("bin/switchboard-root") &&
        validatedFiles.ContainsKey("bin/switchboard-daemon") &&
        validatedFiles.ContainsKey("bin/switchboard") &&
        validatedFiles.ContainsKey("bin/switchboard-installer") &&
        validatedFiles.ContainsKey("engine/mihomo");

    private static void VerifyEntryIdentity(
        SafeFileHandle parent,
        string name,
        (int Device, ulong Inode) expectedIdentity)
    {
        var checkFd = Native.OpenAt(Number(parent), name, Folder);
        if (checkFd < 0)
        {
            throw Failure();
        }

        using var handle = Handle(checkFd);
        var status = Status(handle);
        if ((status.Device, status.Inode) != expectedIdentity)
        {
            throw new IOException("Release cleanup aborted because the quarantined release directory changed.");
        }
    }

    internal static RecordedDirectoryEntry[] CompactDirectoryIdentities(
        IReadOnlyDictionary<string, DirectoryIdentity> directories)
    {
        var ordered = directories
            .OrderBy(pair => pair.Key.Count(c => c == '/'))
            .ThenBy(pair => pair.Key, StringComparer.Ordinal)
            .ToArray();
        var indices = new Dictionary<string, int>(ordered.Length, StringComparer.Ordinal);
        var compact = new RecordedDirectoryEntry[ordered.Length];
        for (var i = 0; i < ordered.Length; i++)
        {
            var (path, id) = ordered[i];
            var slash = path.LastIndexOf('/');
            var parentIndex = slash < 0 ? -1 : indices[path[..slash]];
            var name = slash < 0 ? path : path[(slash + 1)..];
            indices[path] = i;
            compact[i] = new(parentIndex, name, id.Device, id.Inode);
        }

        return compact;
    }

    private static (Dictionary<string, DirectoryIdentity?> AllowedDirs, Dictionary<string, (string Sha256Hex, FileIdentity? ExpectedFileIdentity)> AllowedFileDigests) BuildInventoryAllowlist(
        IReadOnlyList<RecordedAllowedFile> allowedFiles,
        IReadOnlyList<RecordedDirectoryEntry>? allowedDirectories)
    {
        var dirs = new Dictionary<string, DirectoryIdentity?>(StringComparer.Ordinal);
        if (allowedDirectories is not null)
        {
            foreach (var (path, (device, inode)) in ExpandPinnedDirectories(allowedDirectories))
            {
                dirs[path] = new DirectoryIdentity(device, inode);
            }
        }
        else
        {
            dirs["bin"] = null;
            dirs["engine"] = null;
            dirs["launchd"] = null;
        }

        var files = new Dictionary<string, (string Sha256Hex, FileIdentity? ExpectedFileIdentity)>(StringComparer.Ordinal);
        foreach (var entry in allowedFiles)
        {
            files[entry.RelativePath] = (entry.Sha256Hex, entry.ExpectedFileIdentity);
            if (allowedDirectories is null)
            {
                for (var slash = entry.RelativePath.IndexOf('/'); slash >= 0; slash = entry.RelativePath.IndexOf('/', slash + 1))
                {
                    dirs.TryAdd(entry.RelativePath[..slash], null);
                }
            }
        }

        return (dirs, files);
    }

    private static bool IsTempInstallDir(string name) =>
        name.Length == 45 && name.StartsWith(".install-dir-", StringComparison.Ordinal) && IsLowerHex(name.AsSpan(13));

    private void ValidateInventoryTree(
        SafeFileHandle directory,
        string relativePrefix,
        int depth,
        Dictionary<string, DirectoryIdentity?> allowedDirs,
        Dictionary<string, (string Sha256Hex, FileIdentity? ExpectedFileIdentity)> allowedFileDigests,
        Dictionary<string, (int Device, ulong Inode)> validatedDirs,
        Dictionary<string, (int Device, ulong Inode, long Size, string Sha256Hex)> validatedFiles,
        bool allowTempInstallDirs,
        ref int budget)
    {
        if (depth > 61)
        {
            throw new IOException("Release directory exceeds the maximum staging depth.");
        }

        var entries = ListOpenDirectory(directory, maxEntries: 1024)
            ?? throw new IOException("Release directory exceeds the listing limit.");
        foreach (var name in entries)
        {
            if (--budget < 0)
            {
                throw new IOException("Release directory exceeds the recorded inventory bound.");
            }

            var relPath = relativePrefix.Length == 0 ? name : relativePrefix + "/" + name;
            var childFd = Native.OpenAt(Number(directory), name, Read);
            if (childFd < 0)
            {
                throw Failure();
            }

            using var child = Handle(childFd);
            var status = Status(child);
            if (status.IsDirectory)
            {
                var isTempDir = allowTempInstallDirs &&
                    (relativePrefix.Length == 0 ||
                     ((relativePrefix == "dashboard" || relativePrefix.StartsWith("dashboard/", StringComparison.Ordinal)) &&
                      allowedDirs.ContainsKey(relativePrefix))) &&
                    IsTempInstallDir(name);
                if (isTempDir)
                {
                    if (!IsOwnedDirectory(status, requirePrivate: false) ||
                        ListOpenDirectory(child, maxEntries: 1) is not { Count: 0 })
                    {
                        throw new IOException($"Refusing to remove non-empty or unowned staging directory '{relPath}'.");
                    }

                    validatedDirs[relPath] = (status.Device, status.Inode);
                    continue;
                }

                if (!allowedDirs.TryGetValue(relPath, out var expectedDirId) ||
                    !IsOwnedDirectory(status, requirePrivate: relPath is "engine" or "launchd") ||
                    (expectedDirId is { } expectedId && new DirectoryIdentity(status.Device, status.Inode) != expectedId))
                {
                    throw new IOException($"Refusing to remove unexpected directory '{relPath}' inside release directory.");
                }

                validatedDirs[relPath] = (status.Device, status.Inode);
                ValidateInventoryTree(child, relPath, depth + 1, allowedDirs, allowedFileDigests, validatedDirs, validatedFiles, allowTempInstallDirs, ref budget);
            }
            else
            {
                var isTemp = relativePrefix.Length > 0 && allowedDirs.ContainsKey(relativePrefix) && IsTempInstallFile(name);
                string? expectedDigest = null;
                if (!isTemp)
                {
                    if (!allowedFileDigests.TryGetValue(relPath, out var allowed))
                    {
                        throw new IOException($"Refusing to remove unexpected file '{relPath}' inside release directory.");
                    }

                    if (allowed.ExpectedFileIdentity is { } expectedFileId &&
                        new FileIdentity(status.Device, status.Inode) != expectedFileId)
                    {
                        throw new IOException($"Refusing to remove file '{relPath}' whose filesystem identity does not match the installer record.");
                    }

                    expectedDigest = allowed.Sha256Hex;
                }

                var actualDigest = ValidateRecordedFile(child, status, relPath, isTemp, expectedDigest);
                validatedFiles[relPath] = (status.Device, status.Inode, status.Size, actualDigest);
            }
        }
    }

    private void VerifyTreeMatchesPinnedInventory(
        SafeFileHandle directory,
        string relativePrefix,
        int depth,
        Dictionary<string, (int Device, ulong Inode)> validatedDirs,
        Dictionary<string, (int Device, ulong Inode, long Size, string Sha256Hex)> validatedFiles,
        ref int budget)
    {
        if (depth > 61)
        {
            throw new IOException("Quarantined release directory exceeds the maximum staging depth.");
        }

        var entries = ListOpenDirectory(directory, maxEntries: 1024)
            ?? throw new IOException("Quarantined release directory exceeds the listing limit.");
        foreach (var name in entries)
        {
            if (--budget < 0)
            {
                throw new IOException("Quarantined release directory exceeds the pinned inventory bound.");
            }

            var relPath = relativePrefix.Length == 0 ? name : relativePrefix + "/" + name;
            var childFd = Native.OpenAt(Number(directory), name, Read);
            if (childFd < 0)
            {
                throw Failure();
            }

            using var child = Handle(childFd);
            var status = Status(child);
            if (status.IsDirectory)
            {
                if (!IsOwnedDirectory(status, requirePrivate: relPath is "engine" or "launchd") ||
                    !validatedDirs.TryGetValue(relPath, out var expectedId) ||
                    expectedId != (status.Device, status.Inode))
                {
                    throw new IOException($"Refusing to resume cleanup because directory '{relPath}' does not match the validated inventory.");
                }

                if (IsTempInstallDir(name))
                {
                    if (ListOpenDirectory(child, maxEntries: 1) is not { Count: 0 })
                    {
                        throw new IOException($"Refusing to resume cleanup because temporary directory '{relPath}' is no longer empty.");
                    }
                }
                else
                {
                    VerifyTreeMatchesPinnedInventory(child, relPath, depth + 1, validatedDirs, validatedFiles, ref budget);
                }
            }
            else
            {
                var isTemp = IsTempInstallFile(name);
                var requiredMode = RequiredModeForRecordedFile(relPath, isTemp);
                if (!IsOwnedRegularFile(status, requiredMode) ||
                    !validatedFiles.TryGetValue(relPath, out var expected) ||
                    (expected.Device, expected.Inode, expected.Size) != (status.Device, status.Inode, status.Size))
                {
                    throw new IOException($"Refusing to resume cleanup because file '{relPath}' does not match the validated inventory.");
                }

                var maxBytes = MaxBytesForRecordedFile(relPath, isTemp);
                if (!string.Equals(HashOpenFile(child, status.Size, maxBytes), expected.Sha256Hex, StringComparison.Ordinal))
                {
                    throw new IOException($"Refusing to resume cleanup because file '{relPath}' no longer matches its validated digest.");
                }
            }
        }
    }

    private string ValidateRecordedFile(SafeFileHandle file, FileStatus status, string relPath, bool isTemp, string? expectedSha256Hex)
    {
        if (isTemp)
        {
            if (!IsOwnedRegularFile(status))
            {
                throw new IOException($"Refusing to remove unvalidated temporary file '{relPath}'.");
            }

            return HashOpenFile(file, status.Size, MaxBytesForRecordedFile(relPath, isTemp: true));
        }

        var isExecutable = relPath.StartsWith("bin/", StringComparison.Ordinal) ||
            relPath.StartsWith("engine/", StringComparison.Ordinal);
        var isDashboard = relPath.StartsWith("dashboard/", StringComparison.Ordinal);
        var requiredMode = RequiredModeForRecordedFile(relPath, isTemp: false);

        if (!IsOwnedRegularFile(status, requiredMode))
        {
            throw new IOException($"Refusing to remove file '{relPath}' with unexpected ownership or permissions.");
        }

        if (isDashboard && status.Size is < 1 or > BundleManifest.MaxAssetBytes)
        {
            throw new IOException($"Refusing to remove dashboard file '{relPath}' outside signed asset size bounds.");
        }

        var requireNativeMachOError = !IsSandbox && isExecutable
            ? $"Refusing to remove non-Mach-O binary '{relPath}'."
            : null;
        var actualDigest = HashOpenFile(
            file, status.Size, MaxBytesForRecordedFile(relPath, isTemp: false), requireNativeMachOError);
        if (expectedSha256Hex is null || !string.Equals(actualDigest, expectedSha256Hex, StringComparison.Ordinal))
        {
            throw new IOException($"Refusing to remove file '{relPath}' whose digest does not match the installer record.");
        }

        return actualDigest;
    }

    private static int? RequiredModeForRecordedFile(string relPath, bool isTemp) =>
        isTemp ? null
        : relPath.StartsWith("bin/", StringComparison.Ordinal) || relPath.StartsWith("engine/", StringComparison.Ordinal) ? Modes.PublicDir
        : relPath.StartsWith("launchd/", StringComparison.Ordinal) ? Modes.PrivateFile
        : relPath.StartsWith("dashboard/", StringComparison.Ordinal) ? Modes.PublicFile
        : throw new IOException($"Unexpected recorded file scope '{relPath}'.");

    private static int MaxBytesForRecordedFile(string relPath, bool isTemp) =>
        isTemp ? 256 * 1024 * 1024
        : relPath.StartsWith("launchd/", StringComparison.Ordinal) ? 65536
        : relPath.StartsWith("dashboard/", StringComparison.Ordinal) ? BundleManifest.MaxAssetBytes
        : 256 * 1024 * 1024;

    internal static string HashOpenFile(
        SafeFileHandle file, long expectedSize, int maxBytes, string? requireNativeMachOError = null)
    {
        if (expectedSize < 0 || expectedSize > maxBytes)
        {
            throw new IOException("Release file exceeds the expected bounded size.");
        }

        if (requireNativeMachOError is not null && expectedSize < 32)
        {
            throw new IOException(requireNativeMachOError);
        }

        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = new byte[(int)Math.Min(expectedSize, 65536)];
        Span<byte> header = stackalloc byte[32];
        var headerRead = 0;
        var headerChecked = requireNativeMachOError is null;
        long offset = 0;
        while (offset < expectedSize)
        {
            var toRead = (int)Math.Min(buffer.Length, expectedSize - offset);
            var count = Native.ReadAt(file, buffer.AsSpan(0, toRead), offset);
            if (count == 0)
            {
                throw new IOException("Release file shrank while hashing.");
            }

            if (!headerChecked)
            {
                var copy = Math.Min(count, header.Length - headerRead);
                buffer.AsSpan(0, copy).CopyTo(header[headerRead..]);
                headerRead += copy;
                if (headerRead == header.Length)
                {
                    if (!IsNativeMachOExecutableHeader(header))
                    {
                        throw new IOException(requireNativeMachOError!);
                    }

                    headerChecked = true;
                }
            }

            hasher.AppendData(buffer, 0, count);
            offset += count;
        }

        if (Status(file).Size != offset)
        {
            throw new IOException("Release file changed size while hashing.");
        }

        return Convert.ToHexStringLower(hasher.GetHashAndReset());
    }

    private void RemoveValidatedInventoryTree(
        SafeFileHandle directory,
        string quarantinedPath,
        string relativePrefix,
        int depth,
        Dictionary<string, (int Device, ulong Inode)> validatedDirs,
        Dictionary<string, (int Device, ulong Inode, long Size, string Sha256Hex)> validatedFiles,
        ref int budget)
    {
        if (depth > 61)
        {
            throw new IOException("Quarantined release directory exceeds the removal depth limit.");
        }

        var entries = ListOpenDirectory(directory, maxEntries: 1024)
            ?? throw new IOException("Quarantined release directory exceeds the listing limit.");
        foreach (var name in entries)
        {
            if (--budget < 0)
            {
                throw new IOException("Quarantined release directory exceeds the removal bound.");
            }

            var relPath = relativePrefix.Length == 0 ? name : relativePrefix + "/" + name;
            var childFd = Native.OpenAt(Number(directory), name, Read);
            if (childFd < 0)
            {
                throw Failure();
            }

            using var child = Handle(childFd);
            var status = Status(child);
            if (status.IsDirectory)
            {
                if (!IsOwnedDirectory(status, requirePrivate: relPath is "engine" or "launchd") ||
                    !validatedDirs.TryGetValue(relPath, out var expectedId) ||
                    expectedId != (status.Device, status.Inode))
                {
                    throw new IOException($"Release cleanup aborted because directory '{relPath}' changed during removal.");
                }

                if (IsTempInstallDir(name))
                {
                    if (ListOpenDirectory(child, maxEntries: 1) is not { Count: 0 })
                    {
                        throw new IOException($"Release cleanup aborted because temporary directory '{relPath}' is no longer empty.");
                    }
                }
                else
                {
                    RemoveValidatedInventoryTree(child, quarantinedPath, relPath, depth + 1, validatedDirs, validatedFiles, ref budget);
                }

                OnAfterValidateBeforeUnlink(quarantinedPath, relPath, isDirectory: true);
                VerifyEntryIdentity(directory, name, expectedId);
                if (Native.UnlinkAt(Number(directory), name, Native.RemoveDirectory) != 0)
                {
                    throw Failure();
                }
            }
            else
            {
                var isTemp = IsTempInstallFile(name);
                var requiredMode = RequiredModeForRecordedFile(relPath, isTemp);
                if (!IsOwnedRegularFile(status, requiredMode) ||
                    !validatedFiles.TryGetValue(relPath, out var expected) ||
                    (expected.Device, expected.Inode, expected.Size) != (status.Device, status.Inode, status.Size))
                {
                    throw new IOException($"Release cleanup aborted because file '{relPath}' changed during removal.");
                }

                var maxBytes = MaxBytesForRecordedFile(relPath, isTemp);
                if (!string.Equals(HashOpenFile(child, status.Size, maxBytes), expected.Sha256Hex, StringComparison.Ordinal))
                {
                    throw new IOException($"Release cleanup aborted because file '{relPath}' changed contents during removal.");
                }

                OnAfterValidateBeforeUnlink(quarantinedPath, relPath, isDirectory: false);
                VerifyFileIdentityBeforeUnlink(directory, name, relPath, expected, requiredMode);
                if (Native.UnlinkAt(Number(directory), name, 0) != 0)
                {
                    throw Failure();
                }
            }
        }
    }

    private void VerifyFileIdentityBeforeUnlink(
        SafeFileHandle directory,
        string name,
        string relPath,
        (int Device, ulong Inode, long Size, string Sha256Hex) expected,
        int? requiredMode = null)
    {
        var recheckFd = Native.OpenAt(Number(directory), name, Read);
        if (recheckFd < 0)
        {
            throw Failure();
        }

        using var recheck = Handle(recheckFd);
        var recheckStatus = Status(recheck);
        if (!IsOwnedRegularFile(recheckStatus, requiredMode) ||
            (recheckStatus.Device, recheckStatus.Inode, recheckStatus.Size) != (expected.Device, expected.Inode, expected.Size))
        {
            throw new IOException($"Release cleanup aborted because file '{relPath}' changed immediately before removal.");
        }
    }

    private static bool PathsOverlapLexically(string managedFull, string externalFull) =>
        string.Equals(externalFull, managedFull, StringComparison.OrdinalIgnoreCase) ||
        externalFull.StartsWith(managedFull + "/", StringComparison.OrdinalIgnoreCase) ||
        managedFull.StartsWith(externalFull + "/", StringComparison.OrdinalIgnoreCase);

    private static HashSet<(int Device, ulong Inode)> WalkDirectoryIdentities(
        string fullPath,
        out (int Device, ulong Inode)? leafId)
    {
        var ancestors = new HashSet<(int Device, ulong Inode)>();
        var current = Handle(Native.Open("/", Folder));
        try
        {
            var rootStatus = Status(current);
            ancestors.Add((rootStatus.Device, rootStatus.Inode));
            foreach (var part in fullPath.Split('/', StringSplitOptions.RemoveEmptyEntries))
            {
                var fd = Native.OpenAt(Number(current), part, Folder);
                if (fd < 0)
                {
                    if (Marshal.GetLastPInvokeError() == Missing)
                    {
                        leafId = null;
                        return ancestors;
                    }

                    throw Failure();
                }

                var next = Handle(fd);
                current.Dispose();
                current = next;
                var status = Status(current);
                ancestors.Add((status.Device, status.Inode));
            }

            var leafStatus = Status(current);
            leafId = (leafStatus.Device, leafStatus.Inode);
            return ancestors;
        }
        finally
        {
            current.Dispose();
        }
    }

    private static bool WalkExternalOverlaps(
        string externalFull,
        (int Device, ulong Inode)? managedId,
        HashSet<(int Device, ulong Inode)> managedAncestors)
    {
        var current = Handle(Native.Open("/", Folder));
        try
        {
            var rootStatus = Status(current);
            var rootId = (rootStatus.Device, rootStatus.Inode);
            var parts = externalFull.Split('/', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 0)
            {
                return managedAncestors.Contains(rootId);
            }

            for (var i = 0; i < parts.Length; i++)
            {
                var isLast = i == parts.Length - 1;
                var fd = Native.OpenAt(Number(current), parts[i], isLast ? Read : Folder);
                if (fd < 0)
                {
                    var err = Marshal.GetLastPInvokeError();
                    if (err == Missing || (!isLast && err == NotDirectory))
                    {
                        return false;
                    }

                    throw Failure();
                }

                var next = Handle(fd);
                current.Dispose();
                current = next;
                var status = Status(current);
                var id = (status.Device, status.Inode);
                if (managedId is { } targetIdentity && id == targetIdentity)
                {
                    return true;
                }

                if (isLast && status.IsDirectory && managedAncestors.Contains(id))
                {
                    return true;
                }
            }

            return false;
        }
        finally
        {
            current.Dispose();
        }
    }

    private bool IsOwnedDirectory(FileStatus status, bool requirePrivate = false) =>
        status.IsDirectory &&
        (!requirePrivate || (status.Mode & 0xFFF) == Modes.PrivateDir) &&
        (IsSandbox || (status.Owner == 0 && status.Group == 0 && (status.Mode & 0x12) == 0));

    private bool IsOwnedRegularFile(FileStatus status, int? requiredMode = null) =>
        status.IsRegularFile &&
        status.Links == 1 &&
        (requiredMode is null || (status.Mode & 0xFFF) == requiredMode.Value) &&
        (IsSandbox || (status.Owner == 0 && status.Group == 0 && (status.Mode & 0x12) == 0));

    internal static bool IsNativeMachOExecutableHeader(ReadOnlySpan<byte> header)
    {
        if (header.Length < 32)
        {
            return false;
        }

        var expectedCpu = RuntimeInformation.ProcessArchitecture switch
        {
            Architecture.Arm64 => 0x0100000Cu,
            Architecture.X64 => 0x01000007u,
            _ => 0u,
        };
        return expectedCpu != 0 &&
            BinaryPrimitives.ReadUInt32LittleEndian(header) == 0xFEEDFACFu &&
            BinaryPrimitives.ReadUInt32LittleEndian(header[4..]) == expectedCpu &&
            BinaryPrimitives.ReadUInt32LittleEndian(header[12..]) == 2u;
    }

    private static List<string>? ListOpenDirectory(SafeFileHandle directory, int maxEntries)
    {
        using var reopened = Handle(Native.OpenAt(Number(directory), ".", Folder));
        var listing = Native.ListingOf(Number(reopened));
        if (listing == 0)
        {
            throw Failure();
        }

        reopened.SetHandleAsInvalid();
        var names = new List<string>();
        try
        {
            while (Native.NextName(listing) is { } child)
            {
                if (names.Count >= maxEntries)
                {
                    return null;
                }

                names.Add(child);
            }
        }
        finally
        {
            Native.CloseListing(listing);
        }

        GC.KeepAlive(directory);
        return names;
    }

    private static bool IsTempInstallFile(string name) =>
        name.Length == 41 && name.StartsWith(".install-", StringComparison.Ordinal) && IsLowerHex(name.AsSpan(9));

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

    public void SetSymlinkAtomically(string linkPath, string targetPath)
    {
        CheckedPath(targetPath);
        using var parent = Parent(linkPath, true) ?? throw new DirectoryNotFoundException();
        var fd = Number(parent);
        var temp = ".link-" + Guid.NewGuid().ToString("N");
        if (Native.Symlink(targetPath, fd, temp) != 0)
        {
            throw Failure();
        }

        if (Native.Rename(fd, temp, fd, Path.GetFileName(linkPath)) != 0)
        {
            Native.UnlinkAt(fd, temp, 0);
            throw new IOException("Atomic symlink replacement failed.");
        }

        Record($"SetSymlinkAtomically {linkPath} -> {targetPath}");
    }

    public void DeleteFileNoFollow(string path)
    {
        OnBeforeDeleteFile(path);
        using var parent = Parent(path, true);
        if (parent is not null && Native.UnlinkAt(Number(parent), Path.GetFileName(path), 0) != 0 &&
            Marshal.GetLastPInvokeError() != Missing)
        {
            throw Failure();
        }

        Record($"DeleteFileNoFollow {path}");
    }

    public bool VerifyExistingReleaseFile(
        string releasesDirectory,
        string versionName,
        DirectoryIdentity expectedRootIdentity,
        string subdirectory,
        string fileName,
        string expectedSha256Hex,
        FileIdentity? expectedFileIdentity = null,
        bool skipIfFileIdentityDiffers = false) =>
        InspectOrDeleteVerifiedReleaseFile(
            releasesDirectory,
            versionName,
            expectedRootIdentity,
            subdirectory,
            fileName,
            expectedSha256Hex,
            delete: false,
            expectedFileIdentity,
            skipIfFileIdentityDiffers);

    public bool DeleteVerifiedReleaseFile(
        string releasesDirectory,
        string versionName,
        DirectoryIdentity expectedRootIdentity,
        string subdirectory,
        string fileName,
        string expectedSha256Hex,
        FileIdentity? expectedFileIdentity = null,
        bool skipIfFileIdentityDiffers = false) =>
        InspectOrDeleteVerifiedReleaseFile(
            releasesDirectory,
            versionName,
            expectedRootIdentity,
            subdirectory,
            fileName,
            expectedSha256Hex,
            delete: true,
            expectedFileIdentity,
            skipIfFileIdentityDiffers);

    private bool InspectOrDeleteVerifiedReleaseFile(
        string releasesDirectory,
        string versionName,
        DirectoryIdentity expectedRootIdentity,
        string subdirectory,
        string fileName,
        string expectedSha256Hex,
        bool delete,
        FileIdentity? expectedFileIdentity,
        bool skipIfFileIdentityDiffers)
    {
        if (subdirectory is not ("engine" or "launchd") ||
            string.IsNullOrWhiteSpace(versionName) || versionName.Contains('/') || versionName is "." or ".." ||
            string.IsNullOrWhiteSpace(fileName) || fileName.Contains('/') || fileName is "." or ".." ||
            expectedSha256Hex.Length != 64 || !IsLowerHex(expectedSha256Hex))
        {
            throw new IOException("Invalid verified release file target.");
        }

        var relPath = subdirectory + "/" + fileName;
        var isEngineOverride = subdirectory == "engine";
        if (isEngineOverride)
        {
            if (!string.Equals(fileName, "override-" + expectedSha256Hex, StringComparison.Ordinal))
            {
                throw new IOException("Verified engine override filename does not match expected digest.");
            }
        }
        else if (fileName is not ("com.switchboard.root.plist" or "com.switchboard.daemon.plist"))
        {
            throw new IOException("Unexpected launchd plist name for verified access.");
        }

        if (delete)
        {
            OnBeforeDeleteVerifiedReleaseFile(versionName, relPath);
        }

        using var releasesHandle = OpenIfPresent(releasesDirectory, writing: delete && !IsSandbox);
        if (releasesHandle is null)
        {
            return false;
        }

        var rootFd = Native.OpenAt(Number(releasesHandle), versionName, Folder);
        if (rootFd < 0)
        {
            if (Marshal.GetLastPInvokeError() == Missing)
            {
                return false;
            }

            throw Failure();
        }

        using var rootHandle = Handle(rootFd);
        var rootStatus = Status(rootHandle);
        if (!IsOwnedDirectory(rootStatus, requirePrivate: false) ||
            new DirectoryIdentity(rootStatus.Device, rootStatus.Inode) != expectedRootIdentity)
        {
            throw new IOException($"Refusing to access '{relPath}' because release directory '{versionName}' identity does not match provenance.");
        }

        var subFd = Native.OpenAt(Number(rootHandle), subdirectory, Folder);
        if (subFd < 0)
        {
            if (Marshal.GetLastPInvokeError() == Missing)
            {
                return false;
            }

            throw Failure();
        }

        using var subHandle = Handle(subFd);
        var subStatus = Status(subHandle);
        if (!IsOwnedDirectory(subStatus, requirePrivate: true))
        {
            throw new IOException($"Refusing to access '{relPath}' inside directory with unexpected ownership or permissions.");
        }

        var fileFd = Native.OpenAt(Number(subHandle), fileName, Read);
        if (fileFd < 0)
        {
            if (Marshal.GetLastPInvokeError() == Missing)
            {
                return false;
            }

            throw Failure();
        }

        using var fileHandle = Handle(fileFd);
        var fileStatus = Status(fileHandle);
        if (expectedFileIdentity is { } expectedFileId &&
            new FileIdentity(fileStatus.Device, fileStatus.Inode) != expectedFileId)
        {
            if (skipIfFileIdentityDiffers)
            {
                return false;
            }

            throw new IOException($"Refusing to accept '{relPath}' because its file identity does not match the installer record.");
        }

        var requiredMode = isEngineOverride ? Modes.PublicDir : Modes.PrivateFile;
        if (!IsOwnedRegularFile(fileStatus, requiredMode))
        {
            throw new IOException($"Refusing to accept '{relPath}' with unexpected ownership or permissions.");
        }

        var requireNativeMachOError = !IsSandbox && isEngineOverride
            ? $"Refusing to accept non-Mach-O engine override '{relPath}'."
            : null;
        var actualDigest = HashOpenFile(
            fileHandle, fileStatus.Size, isEngineOverride ? 256 * 1024 * 1024 : 65536, requireNativeMachOError);
        if (!string.Equals(actualDigest, expectedSha256Hex, StringComparison.Ordinal))
        {
            throw new IOException($"Refusing to accept '{relPath}' because its content no longer matches the recorded digest.");
        }

        if (!delete)
        {
            return true;
        }

        VerifyFileIdentityBeforeUnlink(subHandle, fileName, relPath, (fileStatus.Device, fileStatus.Inode, fileStatus.Size, actualDigest), requiredMode);
        if (Native.UnlinkAt(Number(subHandle), fileName, 0) != 0)
        {
            if (Marshal.GetLastPInvokeError() == Missing)
            {
                return false;
            }

            throw Failure();
        }

        Record($"DeleteVerifiedReleaseFile {releasesDirectory}/{versionName}/{relPath}");
        return true;
    }

    public void DeleteDirectoryRecursive(string path)
    {
        using var parent = Parent(path, true);
        if (parent is not null)
        {
            var budget = 100_000;
            Remove(Number(parent), Path.GetFileName(path), 0, ref budget);
        }

        Record($"DeleteDirectoryRecursive {path}");
    }

    private static void Remove(int parent, string name, int depth, ref int budget)
    {
        if (depth > 64 || --budget < 0)
        {
            throw new IOException("Installation tree exceeds the removal limit.");
        }

        var fd = Native.OpenAt(parent, name, Folder);
        if (fd < 0)
        {
            var error = Marshal.GetLastPInvokeError();
            if (error == Missing || depth > 0 && error is (NotDirectory or Link) && Native.UnlinkAt(parent, name, 0) == 0)
            {
                return;
            }

            throw Failure();
        }

        using var directory = Handle(fd);
        using var duplicate = Handle(Native.Duplicate(fd));
        var listing = Native.ListingOf(Number(duplicate));
        if (listing == 0)
        {
            throw Failure();
        }

        duplicate.SetHandleAsInvalid();
        try
        {
            while (Native.NextName(listing) is { } child)
            {
                Remove(fd, child, depth + 1, ref budget);
            }
        }
        finally
        {
            Native.CloseListing(listing);
        }

        GC.KeepAlive(directory);
        if (Native.UnlinkAt(parent, name, Native.RemoveDirectory) != 0)
        {
            throw Failure();
        }
    }
}
