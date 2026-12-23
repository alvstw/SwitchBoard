using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using SwitchBoard.Network.Contracts.Configuration;

namespace SwitchBoard.Network.Mihomo.Control;

internal static class EngineFiles
{
    private const string SystemLibrary = "/usr/lib/libSystem.B.dylib";
    private const int NonBlocking = 0x0004;
    private const int DirectoryOnly = 0x0010_0000;
    private const int CloseOnExec = 0x0100_0000;
    private const int NoFollowAnywhere = 0x2000_0000;
    private const int GroupOrOtherWrite = 0x12;
    private const int AtRemoveDir = 0x80;
    internal const UnixFileMode PrivateFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    internal const UnixFileMode PrivateDirectory = PrivateFile | UnixFileMode.UserExecute;

    // Darwin 64-bit inode layout on both supported architectures.
    [StructLayout(LayoutKind.Explicit, Size = 144)]
    private struct Status
    {
        [FieldOffset(4)] public ushort Mode;
        [FieldOffset(6)] public ushort Links;
        [FieldOffset(16)] public uint Owner;
        [FieldOffset(20)] public uint Group;
        [FieldOffset(96)] public long Size;
    }

    [DllImport(SystemLibrary, EntryPoint = "geteuid")]
    private static extern uint EffectiveUser();

    [DllImport(SystemLibrary, EntryPoint = "open")]
    private static extern int Open(nint path, int flags);

    [DllImport(SystemLibrary, EntryPoint = "fstat")]
    private static extern int Stat(int descriptor, out Status status);

    [DllImport(SystemLibrary, EntryPoint = "fstat$INODE64")]
    private static extern int IntelStat(int descriptor, out Status status);

    [DllImport(SystemLibrary, EntryPoint = "lstat", SetLastError = true)]
    private static extern int LinkStat(nint path, out Status status);

    [DllImport(SystemLibrary, EntryPoint = "lstat$INODE64", SetLastError = true)]
    private static extern int IntelLinkStat(nint path, out Status status);

    [DllImport(SystemLibrary, EntryPoint = "mkdirat", SetLastError = true)]
    private static extern int MkdirAt(int parent, nint name, ushort mode);

    [DllImport(SystemLibrary, EntryPoint = "unlinkat", SetLastError = true)]
    private static extern int UnlinkAt(int parent, nint name, int flags);

    private static bool Intel => RuntimeInformation.ProcessArchitecture == Architecture.X64;

    internal static bool IsRootProcess() => EffectiveUser() == 0;

    internal static bool IsSafeParentDirectoryStatus(ushort mode, uint owner, uint expectedOwner) =>
        owner == expectedOwner && (mode & GroupOrOtherWrite) == 0;

    internal static bool IsCanonical(string path) =>
        !string.IsNullOrWhiteSpace(path) && Path.IsPathFullyQualified(path) && !Path.EndsInDirectorySeparator(path)
        && !path.Contains("..", StringComparison.Ordinal) && !path.Any(char.IsControl) && Path.GetFullPath(path) == path;

    internal static string RequirePath(string path) =>
        IsCanonical(path) ? path : throw new ArgumentException("A canonical absolute path is required.", nameof(path));

    internal static string PhysicalPath(string path)
    {
        var canonical = RequirePath(path);
        return !IsRootProcess() && (canonical.StartsWith("/var/", StringComparison.Ordinal) || canonical.StartsWith("/tmp/", StringComparison.Ordinal))
            ? "/private" + canonical
            : canonical;
    }

    internal static string FormatSafePaths(params string[] paths)
    {
        var resolved = new string[paths.Length];
        for (var i = 0; i < paths.Length; i++)
        {
            var candidate = PhysicalPath(paths[i]);
            if (candidate.Contains(':', StringComparison.Ordinal))
            {
                throw new ArgumentException("Safe path entry must not contain a path-list separator.", nameof(paths));
            }

            resolved[i] = candidate;
        }

        return string.Join(':', resolved);
    }

    // SECURITY INVARIANT: INV-ENGINE-PINNED
    // A digest checked on one file must not authorize a different executable at the same path.
    internal static void CheckParents(string path)
    {
        if (!IsRootProcess())
        {
            return;
        }

        CheckParentsForOwner(path, 0);
    }

    internal static void CheckParentsForOwner(string path, uint expectedOwner)
    {
        if (path != "/")
        {
            RequirePath(path);
        }

        for (var parent = Path.GetDirectoryName(path); parent is not null; parent = Path.GetDirectoryName(parent))
        {
            using var directory = OpenChecked(parent, DirectoryOnly, expectedOwner, out _);
        }
    }

    internal static void EnsurePrivateDirectory(string path)
    {
        CheckParents(RequirePath(path));
        Directory.CreateDirectory(path, PrivateDirectory);
        CheckPrivateDirectory(path);
    }

    internal static string CreatePrivateScratchDirectory(string parentDirectory, string prefix)
    {
        var canonicalParent = RequirePath(parentDirectory);
        if (string.IsNullOrEmpty(prefix) || !prefix.All(static ch => char.IsAsciiLetterOrDigit(ch) || ch is '-' or '_'))
        {
            throw new ArgumentException("A valid ASCII scratch directory prefix is required.", nameof(prefix));
        }

        EnsurePrivateDirectory(canonicalParent);
        using var parentHandle = OpenPrivateDirectory(canonicalParent);
        var name = prefix + Guid.NewGuid().ToString("N");
        var child = canonicalParent + "/" + name;

        var nativeName = Marshal.StringToCoTaskMemUTF8(name);
        var created = false;
        try
        {
            if (MkdirAt((int)parentHandle.DangerousGetHandle(), nativeName, (ushort)PrivateDirectory) != 0)
            {
                throw new IOException("Could not create the private scratch directory.");
            }

            created = true;
            CheckPrivateDirectory(child);
            return PhysicalPath(child);
        }
        catch
        {
            if (created)
            {
                _ = UnlinkAt((int)parentHandle.DangerousGetHandle(), nativeName, AtRemoveDir);
            }

            throw;
        }
        finally
        {
            Marshal.FreeCoTaskMem(nativeName);
        }
    }

    internal static void CheckControllerSocket(string path)
    {
        if (IsRootProcess())
        {
            CheckParents(path);
            CheckPrivateDirectory(Path.GetDirectoryName(path)!);
            if (!HasOwnedSocket(path))
            {
                throw new IOException("The private controller socket is missing.");
            }
        }
    }

    private static SafeFileHandle OpenPrivateDirectory(string path)
    {
        var directory = OpenChecked(path, DirectoryOnly, out var status);
        if ((status.Mode & 0xFFF) != (int)PrivateDirectory || (IsRootProcess() && status.Group != 0))
        {
            directory.Dispose();
            throw new IOException("The engine directory is not private.");
        }

        return directory;
    }

    private static void CheckPrivateDirectory(string path)
    {
        using var directory = OpenPrivateDirectory(path);
    }

    internal static byte[] ReadConfiguration(string path)
    {
        using var file = OpenRegular(path, NetworkLimits.MaxCompiledConfigBytes, privateFile: true);
        var length = file.Length;
        if (length is <= 0 or > NetworkLimits.MaxCompiledConfigBytes)
        {
            throw new IOException("Invalid configuration size.");
        }

        var bytes = new byte[(int)length];
        file.ReadExactly(bytes);
        if (file.ReadByte() != -1)
        {
            throw new IOException("The configuration changed during verification.");
        }

        return bytes;
    }

    internal static FileStream OpenRegular(string path, long maxBytes, bool privateFile = false, bool allowEmpty = false)
    {
        CheckParents(RequirePath(path));
        var handle = OpenChecked(path, 0, out var status);
        try
        {
            if ((status.Mode & 0xF000) != 0x8000 || status.Links != 1 || status.Size < (allowEmpty ? 0 : 1)
                || status.Size > maxBytes
                || (privateFile && EffectiveUser() == 0 && (status.Mode & 0x3F) != 0))
            {
                throw new IOException("Unsafe engine file.");
            }

            return new FileStream(handle, FileAccess.Read);
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    private static SafeFileHandle OpenChecked(string path, int flags, out Status status) =>
        OpenChecked(path, flags, EffectiveUser(), out status);

    private static SafeFileHandle OpenChecked(string path, int flags, uint expectedOwner, out Status status)
    {
        // The macOS temporary directory uses these two system aliases in unprivileged rehearsals.
        if (expectedOwner != 0 && (path.StartsWith("/var/", StringComparison.Ordinal) || path.StartsWith("/tmp/", StringComparison.Ordinal)))
        {
            path = "/private" + path;
        }

        var native = Marshal.StringToCoTaskMemUTF8(path);
        int fd;
        try
        {
            fd = Open(native, flags | NoFollowAnywhere | NonBlocking | CloseOnExec);
        }
        finally
        {
            Marshal.FreeCoTaskMem(native);
        }

        if (fd < 0)
        {
            throw new IOException("Could not open the engine file safely.");
        }

        var handle = new SafeFileHandle(fd, ownsHandle: true);
        var result = Intel ? IntelStat(fd, out status) : Stat(fd, out status);
        if (result != 0 || !IsSafeParentDirectoryStatus(status.Mode, status.Owner, expectedOwner))
        {
            handle.Dispose();
            throw new IOException("Unsafe engine file ownership or permissions.");
        }

        return handle;
    }

    internal static bool HasOwnedSocket(string path)
    {
        var native = Marshal.StringToCoTaskMemUTF8(path);
        try
        {
            var result = Intel ? IntelLinkStat(native, out var status) : LinkStat(native, out status);
            if (result != 0 && Marshal.GetLastPInvokeError() == 2)
            {
                return false;
            }

            if (result != 0 || (status.Mode & 0xF000) != 0xC000 || status.Owner != EffectiveUser() || status.Links != 1)
            {
                throw new IOException("Unexpected controller socket entry.");
            }

            return true;
        }
        finally
        {
            Marshal.FreeCoTaskMem(native);
        }
    }
}
