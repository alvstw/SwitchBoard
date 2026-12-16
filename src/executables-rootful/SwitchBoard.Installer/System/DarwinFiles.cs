using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
using SwitchBoard.Installer.Layout;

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
        path.StartsWith("/var/", StringComparison.Ordinal) || path.StartsWith("/tmp/", StringComparison.Ordinal)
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

    public bool HasPermissions(string path, int mode, string owner, string group)
    {
        using var parent = Parent(path, true) ?? throw new DirectoryNotFoundException();
        using var file = Handle(Native.OpenAt(Number(parent), Path.GetFileName(path), Read));
        var status = Status(file);
        var (uid, gid) = Ownership(owner, group);
        return status.IsRegularFile && status.Links == 1 && (status.Mode & 0xFFF) == mode &&
            (IsSandbox || status.Owner == uid && status.Group == gid);
    }

    public byte[] ReadFileBounded(string path, int maxBytes)
    {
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

    private static byte[] ReadBounded(SafeFileHandle file, int maxBytes)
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
            var count = RandomAccess.Read(file, bytes.AsSpan(offset), offset);
            if (count == 0)
            {
                throw new EndOfStreamException();
            }

            offset += count;
        }

        if (RandomAccess.GetLength(file) != offset)
        {
            throw new IOException("The input changed while being read.");
        }

        return bytes;
    }

    public void PlaceFileAtomically(string path, ReadOnlySpan<byte> content, int mode, string owner, string group)
    {
        using var parent = Parent(path, true) ?? throw new DirectoryNotFoundException();
        var fd = Number(parent);
        var temp = ".install-" + Guid.NewGuid().ToString("N");
        using var file = Handle(Native.CreateAt(fd, temp, CreateExclusive, Modes.PrivateFile, 0, 0, 0, 0, Modes.PrivateFile));
        try
        {
            RandomAccess.Write(file, content, 0);
            SetPermissions(file, mode, owner, group);
            RandomAccess.FlushToDisk(file);
            if (Native.Rename(fd, temp, fd, Path.GetFileName(path)) != 0)
            {
                throw Failure();
            }
        }
        catch
        {
            Native.UnlinkAt(fd, temp, 0);
            throw;
        }

        Record($"PlaceFileAtomically {Convert.ToString(mode, 8)} {owner}:{group} {path}");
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
        using var parent = Parent(path, true);
        if (parent is not null && Native.UnlinkAt(Number(parent), Path.GetFileName(path), 0) != 0 &&
            Marshal.GetLastPInvokeError() != Missing)
        {
            throw Failure();
        }

        Record($"DeleteFileNoFollow {path}");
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
