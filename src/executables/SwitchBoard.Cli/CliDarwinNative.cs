using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace SwitchBoard.Cli;

internal static partial class CliDarwinNative
{
    private const string SystemLibrary = "/usr/lib/libSystem.B.dylib";

    internal const int OpenNonBlocking = 0x4;
    internal const int OpenNoFollow = 0x100;
    internal const int OpenDirectory = 0x0010_0000;
    internal const int OpenCloseOnExec = 0x0100_0000;
    internal const int OpenNoFollowAnywhere = 0x2000_0000;
    internal const int OpenNoFollowDirFlags = OpenNonBlocking | OpenDirectory | OpenNoFollow | OpenCloseOnExec;
    internal const int OpenNoFollowAnyDirFlags = OpenNonBlocking | OpenDirectory | OpenNoFollowAnywhere | OpenCloseOnExec;
    internal const int AtSymlinkNoFollow = 0x0020;

    internal const ushort KindMask = 0xF000;
    internal const ushort DirKind = 0x4000;
    internal const ushort RegularKind = 0x8000;
    internal const ushort SymlinkKind = 0xA000;
    internal const ushort GroupOrOtherWrite = 0x012; // 0022
    internal const ushort OwnerExecute = 0x040; // 0100
    internal const ushort SetUidOrGid = 0xC00; // 06000
    internal const ushort StickyBit = 0x200; // 01000
    internal const ushort Mode0600 = 0x180;
    internal const ushort Mode0700 = 0x1C0;
    internal const ushort PermissionBitsMask = 0xFFF;

    internal const int ErrnoNoEntry = 2;
    internal const int ErrnoInterrupted = 4;
    internal const int MaxPathLen = 1024;

    private static readonly bool Intel = RuntimeInformation.ProcessArchitecture switch
    {
        Architecture.Arm64 => false,
        Architecture.X64 => true,
        var other => throw new PlatformNotSupportedException($"Unsupported architecture {other}."),
    };

    // Darwin sys/stat.h, 64-bit inode layout on both arm64 and x86_64 ($INODE64).
    [StructLayout(LayoutKind.Explicit, Size = 144)]
    internal struct FileStatus
    {
        [FieldOffset(0)] internal int Device;
        [FieldOffset(4)] internal ushort Mode;
        [FieldOffset(6)] internal ushort Links;
        [FieldOffset(8)] internal ulong Inode;
        [FieldOffset(16)] internal uint Owner;
        [FieldOffset(96)] internal long Size;
    }

    [LibraryImport(SystemLibrary, EntryPoint = "geteuid")]
    internal static partial uint GetEffectiveUid();

    [LibraryImport(SystemLibrary, EntryPoint = "open", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    internal static partial int Open(string path, int flags);

    [LibraryImport(SystemLibrary, EntryPoint = "openat", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    internal static partial int OpenAt(SafeFileHandle dir, string name, int flags);

    [LibraryImport(SystemLibrary, EntryPoint = "lstat", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    private static partial int LstatArm(string path, out FileStatus status);

    [LibraryImport(SystemLibrary, EntryPoint = "lstat$INODE64", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    private static partial int LstatIntel(string path, out FileStatus status);

    [LibraryImport(SystemLibrary, EntryPoint = "fstat", SetLastError = true)]
    private static partial int FstatArm(SafeFileHandle file, out FileStatus status);

    [LibraryImport(SystemLibrary, EntryPoint = "fstat$INODE64", SetLastError = true)]
    private static partial int FstatIntel(SafeFileHandle file, out FileStatus status);

    [LibraryImport(SystemLibrary, EntryPoint = "fstatat", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    private static partial int FstatAtArm(SafeFileHandle dir, string name, out FileStatus status, int flags);

    [LibraryImport(SystemLibrary, EntryPoint = "fstatat$INODE64", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    private static partial int FstatAtIntel(SafeFileHandle dir, string name, out FileStatus status, int flags);

    [LibraryImport(SystemLibrary, EntryPoint = "readlinkat", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    internal static partial nint ReadLinkAt(SafeFileHandle dir, string name, Span<byte> buffer, nuint length);

    [LibraryImport(SystemLibrary, EntryPoint = "renameat", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    internal static partial int RenameAt(SafeFileHandle oldDir, string oldName, SafeFileHandle newDir, string newName);

    [LibraryImport(SystemLibrary, EntryPoint = "fchmod", SetLastError = true)]
    internal static partial int Fchmod(SafeFileHandle fd, ushort mode);

    [LibraryImport(SystemLibrary, EntryPoint = "unlinkat", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    internal static partial int UnlinkAt(SafeFileHandle dir, string name, int flags);

    [LibraryImport(SystemLibrary, EntryPoint = "pread", SetLastError = true)]
    private static partial nint PReadRaw(SafeFileHandle file, ref byte buffer, nuint count, long offset);

    internal static int Lstat(string path, out FileStatus status) =>
        Intel ? LstatIntel(path, out status) : LstatArm(path, out status);

    internal static int Fstat(SafeFileHandle file, out FileStatus status) =>
        Intel ? FstatIntel(file, out status) : FstatArm(file, out status);

    internal static int FstatAt(SafeFileHandle dir, string name, out FileStatus status, int flags) =>
        Intel ? FstatAtIntel(dir, name, out status, flags) : FstatAtArm(dir, name, out status, flags);

    // Explicit pread(2) loop avoids .NET RandomAccess.Read returning 0 at non-zero offsets on
    // raw SafeFileHandles opened via openat(2) on macOS .NET 11.
    internal static int PRead(SafeFileHandle file, Span<byte> buffer, long offset)
    {
        if (buffer.IsEmpty)
        {
            return 0;
        }

        while (true)
        {
            var result = PReadRaw(file, ref MemoryMarshal.GetReference(buffer), (nuint)buffer.Length, offset);
            if (result >= 0)
            {
                return (int)result;
            }

            if (Marshal.GetLastPInvokeError() != ErrnoInterrupted)
            {
                throw new IOException($"Could not read file descriptor (errno {Marshal.GetLastPInvokeError()}).");
            }
        }
    }

    internal static string ExpandKnownAlias(string path) =>
        path.StartsWith("/tmp/", StringComparison.OrdinalIgnoreCase) ||
        path.StartsWith("/var/", StringComparison.OrdinalIgnoreCase)
            ? "/private" + path
            : path;
}
