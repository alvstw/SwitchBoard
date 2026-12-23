using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;
using static SwitchBoard.Root.MacOS.Native.DarwinNative;

namespace SwitchBoard.Root.MacOS.Native;

// SECURITY INVARIANT: PRES-ROOT-PLACEMENT
// Pin every directory, refuse links in all components, and mutate only relative to the pinned parent.
public sealed class RootFilesystem
{
    private const int ReadFlags = CloseOnExec | NonBlocking | NoFollowAnywhere;
    private const int Folder = ReadFlags | DirectoryOnly;
    private const int CreateExclusive = 0xa01 | CloseOnExec | NoFollow;
    private const int Missing = 2;
    private const int ExistsAlready = 17;
    private const int PrivateFile = 0x180;
    private const int PrivateDirectory = 0x1c0;
    public const int PrivateFileMode = PrivateFile;
    public const int GroupReadableFileMode = 0x1a0;
    public const int PrivateDirectoryMode = PrivateDirectory;
    public const int GroupReadableDirectoryMode = 0x1e8;
    public const int PublicDirectoryMode = 0x1ed;
    private readonly string _prefix;

    public RootFilesystem(string? sandboxRoot = null, uint stateDirectoryGroup = 0)
    {
        _prefix = string.IsNullOrEmpty(sandboxRoot) ? "" : Path.TrimEndingDirectorySeparator(Path.GetFullPath(sandboxRoot));
        if (_prefix == "/")
        {
            throw new ArgumentException("A sandbox requires its own directory.", nameof(sandboxRoot));
        }

        StateDirectoryGroup = stateDirectoryGroup;
    }

    public bool IsSandbox => _prefix.Length != 0;
    public uint StateDirectoryGroup { get; }

    internal string FullPath(string path)
    {
        if (!Path.IsPathFullyQualified(path) || path != Path.GetFullPath(path) || path.EndsWith('/') ||
            path == _prefix || path.Contains('\0'))
        {
            throw new IOException("Expected a canonical absolute path.");
        }

        var full = IsSandbox && !path.StartsWith(_prefix + "/", StringComparison.Ordinal) ? _prefix + path : path;
        return full.StartsWith("/var/", StringComparison.Ordinal) || full.StartsWith("/tmp/", StringComparison.Ordinal)
            ? "/private" + full : full;
    }

    private static IOException Failure() => new($"File operation refused (errno {Marshal.GetLastPInvokeError()}).");
    private static int Number(SafeFileHandle handle) => (int)handle.DangerousGetHandle();
    private static SafeFileHandle Handle(int fd) => fd >= 0 ? new(fd, true) : throw Failure();

    internal static FileStatus Inspect(SafeFileHandle file) =>
        Status(Number(file), out var status) == 0 ? status : throw Failure();

    private void CheckOwner(FileStatus status)
    {
        if (!IsSandbox && (status.Owner != 0 || (status.Mode & 0x12) != 0))
        {
            throw new IOException("Expected a root-owned object without group or other write access.");
        }
    }

    private SafeFileHandle? DirectoryHandle(string path, bool create)
    {
        var current = Handle(Open("/", Folder));
        try
        {
            foreach (var name in path.Split('/', StringSplitOptions.RemoveEmptyEntries))
            {
                var fd = OpenAt(Number(current), name, Folder);
                if (fd < 0 && Marshal.GetLastPInvokeError() == Missing)
                {
                    if (!create)
                    {
                        current.Dispose();
                        return null;
                    }

                    if (MkdirAt(Number(current), name, PrivateDirectory) != 0 && Marshal.GetLastPInvokeError() != ExistsAlready)
                    {
                        throw Failure();
                    }

                    fd = OpenAt(Number(current), name, Folder);
                }

                var child = Handle(fd);
                current.Dispose();
                current = child;
                CheckOwner(Inspect(current));
            }

            return current;
        }
        catch
        {
            current.Dispose();
            throw;
        }
    }

    internal SafeFileHandle? Parent(string path, bool create = false) =>
        DirectoryHandle(Path.GetDirectoryName(FullPath(path))!, create);

    private bool Matches(FileStatus status, int mode, uint group) =>
        (status.Mode & 0xfff) == mode && (IsSandbox || status.Owner == 0 && status.Group == group);

    private void SetPermissions(SafeFileHandle file, int mode, uint group)
    {
        if (mode is < 0 or > 0x1ff || (mode & 0x12) != 0 ||
            (!IsSandbox && Fchown(Number(file), 0, group) != 0) ||
            Fchmod(Number(file), (ushort)mode) != 0 || !Matches(Inspect(file), mode, group))
        {
            throw new IOException("Could not establish the requested permissions.");
        }
    }

    public void EnsureDirectory(string path, int mode = PrivateDirectory, uint group = 0)
    {
        using var directory = DirectoryHandle(FullPath(path), true)!;
        SetPermissions(directory, mode, group);
    }

    public bool VerifyDirectory(string path, int mode = PrivateDirectory, uint group = 0)
    {
        using var directory = DirectoryHandle(FullPath(path), false);
        return directory is not null && Matches(Inspect(directory), mode, group);
    }

    public IReadOnlyList<string> ListSubdirectoryNames(
        string path,
        Func<string, bool>? nameFilter,
        out bool skippedUnexpected,
        int maxEntries = 10_000)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxEntries);
        skippedUnexpected = false;
        using var directory = DirectoryHandle(FullPath(path), false);
        if (directory is null)
        {
            return [];
        }

        var fd = Number(directory);
        using var duplicate = Handle(Duplicate(fd));
        var listing = Listing(Number(duplicate));
        if (listing == 0)
        {
            throw Failure();
        }

        duplicate.SetHandleAsInvalid();
        var results = new List<string>();
        var seen = 0;
        try
        {
            while (true)
            {
                Marshal.SetLastPInvokeError(0);
                var entry = Next(listing);
                if (entry == 0)
                {
                    if (Marshal.GetLastPInvokeError() != 0)
                    {
                        throw Failure();
                    }

                    break;
                }

                if (++seen > maxEntries)
                {
                    throw new IOException("Directory listing exceeded its entry limit.");
                }

                var child = Marshal.PtrToStringUTF8(entry + 21, (ushort)Marshal.ReadInt16(entry, 18));
                if (string.IsNullOrEmpty(child) || child is "." or ".." || child.Contains('/') || child.Contains('\0'))
                {
                    continue;
                }

                if (nameFilter is not null && !nameFilter(child))
                {
                    continue;
                }

                var childFd = OpenAt(fd, child, Folder);
                if (childFd < 0)
                {
                    if (Marshal.GetLastPInvokeError() != Missing)
                    {
                        skippedUnexpected = true;
                    }

                    continue;
                }

                using var childHandle = Handle(childFd);
                try
                {
                    CheckOwner(Inspect(childHandle));
                }
                catch (IOException)
                {
                    skippedUnexpected = true;
                    continue;
                }

                results.Add(child);
            }
        }
        finally
        {
            CloseListing(listing);
        }

        return results;
    }

    // SECURITY INVARIANT: INV-STATE-LEAST-PRIVILEGE
    // state/ is 0750 root:_switchboard so Daemon can traverse read-only to update metadata while private records stay 0600 root:wheel.
    public void EnsureStateDirectory(string path) =>
        EnsureDirectory(path, GroupReadableDirectoryMode, StateDirectoryGroup);

    private SafeFileHandle? OpenFile(string path)
    {
        using var parent = Parent(path);
        if (parent is null)
        {
            return null;
        }

        var fd = OpenAt(Number(parent), Path.GetFileName(path), ReadFlags);
        if (fd < 0 && Marshal.GetLastPInvokeError() == Missing)
        {
            return null;
        }

        var file = Handle(fd);
        try
        {
            var status = Inspect(file);
            CheckOwner(status);
            if (!status.IsRegularFile || status.Links != 1)
            {
                throw new IOException("Expected a singly linked regular file.");
            }

            return file;
        }
        catch
        {
            file.Dispose();
            throw;
        }
    }

    public bool Exists(string path)
    {
        using var file = OpenFile(path);
        return file is not null;
    }

    public bool VerifyRegularFile(string path, int mode = PrivateFile, uint group = 0)
    {
        using var file = OpenFile(path);
        return file is not null && Matches(Inspect(file), mode, group);
    }

    public byte[] ReadFileBounded(string path, int maxBytes)
    {
        using var file = OpenFile(path) ?? throw new FileNotFoundException();
        var size = Inspect(file).Size;
        if (size < 0 || size > maxBytes || size > Array.MaxLength)
        {
            throw new IOException("File exceeds the permitted length.");
        }

        var bytes = new byte[size];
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

        if (RandomAccess.GetLength(file) != size)
        {
            throw new IOException("File changed during the read.");
        }

        return bytes;
    }

    public bool TryHashRegularFileBounded(string path, int maxBytes, out long size, out string sha256Hex)
    {
        size = 0;
        sha256Hex = string.Empty;
        using var file = OpenFile(path);
        if (file is null)
        {
            return false;
        }

        var fileSize = Inspect(file).Size;
        if (fileSize < 0 || fileSize > maxBytes)
        {
            throw new IOException("File exceeds the permitted length.");
        }

        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = new byte[64 * 1024];
        long offset = 0;
        while (offset < fileSize)
        {
            var chunk = (int)Math.Min(buffer.Length, fileSize - offset);
            var count = RandomAccess.Read(file, buffer.AsSpan(0, chunk), offset);
            if (count == 0)
            {
                throw new EndOfStreamException();
            }

            hash.AppendData(buffer, 0, count);
            offset += count;
        }

        if (RandomAccess.GetLength(file) != fileSize)
        {
            throw new IOException("File changed during the read.");
        }

        size = fileSize;
        sha256Hex = Convert.ToHexStringLower(hash.GetHashAndReset());
        return true;
    }

    public void PlaceFileAtomically(string path, ReadOnlySpan<byte> content, int mode = PrivateFile, uint group = 0)
    {
        using var parent = Parent(path) ?? throw new DirectoryNotFoundException();
        var fd = Number(parent);
        var temp = ".write-" + Guid.NewGuid().ToString("N");
        using var file = Handle(CreateAt(fd, temp, CreateExclusive, PrivateFile, 0, 0, 0, 0, PrivateFile));
        try
        {
            RandomAccess.Write(file, content, 0);
            SetPermissions(file, mode, group);
            if (Sync(Number(file)) != 0 || RenameAt(fd, temp, fd, Path.GetFileName(path)) != 0)
            {
                throw Failure();
            }
        }
        catch
        {
            UnlinkAt(fd, temp, 0);
            throw;
        }

        if (Sync(fd) != 0 || !VerifyRegularFile(path, mode, group) ||
            !content.SequenceEqual(ReadFileBounded(path, content.Length)))
        {
            throw new IOException("Atomic file placement could not be verified.");
        }
    }

    public string? ReadLink(string path)
    {
        using var parent = Parent(path);
        if (parent is null)
        {
            return null;
        }

        Span<byte> buffer = stackalloc byte[1024];
        var count = ReadLinkAt(Number(parent), Path.GetFileName(path), buffer, (nuint)buffer.Length);
        if (count < 0 && Marshal.GetLastPInvokeError() == Missing)
        {
            return null;
        }

        return count > 0 && count < buffer.Length ? Encoding.UTF8.GetString(buffer[..(int)count]) : throw Failure();
    }

    public void SwapSymlinkAtomically(string linkPath, string targetPath)
    {
        var target = FullPath(targetPath);
        using var parent = Parent(linkPath) ?? throw new DirectoryNotFoundException();
        var fd = Number(parent);
        var temp = ".link-" + Guid.NewGuid().ToString("N");
        if (SymlinkAt(target, fd, temp) != 0)
        {
            throw Failure();
        }

        if (RenameAt(fd, temp, fd, Path.GetFileName(linkPath)) != 0)
        {
            UnlinkAt(fd, temp, 0);
            throw new IOException("Atomic link replacement failed.");
        }

        if (Sync(fd) != 0 || ReadLink(linkPath) != target)
        {
            throw new IOException("Atomic link replacement could not be verified.");
        }
    }

    public void DeleteFileNoFollow(string path)
    {
        using var parent = Parent(path);
        if (parent is not null && UnlinkAt(Number(parent), Path.GetFileName(path), 0) != 0 &&
            Marshal.GetLastPInvokeError() != Missing)
        {
            throw Failure();
        }
    }

    public void DeleteDirectoryRecursive(string path)
    {
        using var parent = Parent(path);
        if (parent is not null)
        {
            var budget = 100_000;
            Remove(Number(parent), Path.GetFileName(path), 0, ref budget);
        }
    }

    private void Remove(int parent, string name, int depth, ref int budget)
    {
        if (depth > 64 || --budget < 0)
        {
            throw new IOException("Directory removal exceeded its limit.");
        }

        var fd = OpenAt(parent, name, Folder);
        if (fd < 0)
        {
            var error = Marshal.GetLastPInvokeError();
            if (error == Missing || depth > 0 && error is 20 or 62 && UnlinkAt(parent, name, 0) == 0)
            {
                return;
            }

            throw Failure();
        }

        using var directory = Handle(fd);
        CheckOwner(Inspect(directory));
        using var duplicate = Handle(Duplicate(fd));
        var listing = Listing(Number(duplicate));
        if (listing == 0)
        {
            throw Failure();
        }

        duplicate.SetHandleAsInvalid();
        try
        {
            while (true)
            {
                var entry = Next(listing);
                if (entry == 0)
                {
                    if (Marshal.GetLastPInvokeError() != 0)
                    {
                        throw Failure();
                    }

                    break;
                }

                var child = Marshal.PtrToStringUTF8(entry + 21, (ushort)Marshal.ReadInt16(entry, 18));
                if (child is not ("." or ".."))
                {
                    Remove(fd, child, depth + 1, ref budget);
                }
            }
        }
        finally
        {
            CloseListing(listing);
        }

        if (UnlinkAt(parent, name, 0x80) != 0)
        {
            throw Failure();
        }
    }
}
