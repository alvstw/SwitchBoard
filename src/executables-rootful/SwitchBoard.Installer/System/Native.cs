using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32.SafeHandles;

namespace SwitchBoard.Installer.System;

/// <summary>
/// What the system reports about an open file, read from the descriptor itself. Only the fields the installer
/// decides by are named; the rest of the 144 bytes is the system's.
/// </summary>
[StructLayout(LayoutKind.Explicit, Size = 144)]
internal struct FileStatus
{
    private const int KindMask = 0xF000;

    [FieldOffset(0)]
    public int Device;

    [FieldOffset(4)]
    public ushort Mode;

    [FieldOffset(6)]
    public ushort Links;

    [FieldOffset(8)]
    public ulong Inode;

    [FieldOffset(16)] public uint Owner;
    [FieldOffset(20)] public uint Group;

    [FieldOffset(96)]
    public long Size;

    public readonly bool IsCharacterDevice => (Mode & KindMask) == 0x2000;
    public readonly bool IsDirectory => (Mode & KindMask) == 0x4000;
    public readonly bool IsRegularFile => (Mode & KindMask) == 0x8000;
    public readonly bool IsSymbolicLink => (Mode & KindMask) == 0xA000;
}

/// <summary>
/// The system calls the installer makes directly, because the class library has no way to ask for them: a
/// rename in one step, and opening, listing, and removing without ever following a symbolic link. Nothing here
/// is found at run time by a name that was computed: each is a fixed entry of the system's own library.
/// </summary>
internal static partial class Native
{
    public const int NonBlocking = 0x0004;
    public const int NoFollow = 0x0100;
    public const int DirectoryOnly = 0x0010_0000;
    public const int CloseOnExec = 0x0100_0000;

    /// <summary>No symbolic link is allowed anywhere in the path, not only at its end.</summary>
    public const int NoFollowAnywhere = 0x2000_0000;

    public const int RemoveDirectory = 0x0080;
    public const uint RenameExclusive = 0x0000_0004;

    // SECURITY INVARIANT: the system's library is named by its full path. Named by its file name alone it is
    // searched for, and the search includes the directory the installer was started in: whoever could put a
    // file there would have their code run as root.
    private const string SystemLibrary = "/usr/lib/libSystem.B.dylib";

    [LibraryImport("/System/Library/Frameworks/Security.framework/Security", EntryPoint = "SecTrustSettingsCopyTrustSettings")]
    private static partial int CopyTrustSettings(nint certificate, uint domain, out nint settings);

    [LibraryImport("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", EntryPoint = "CFRelease")]
    private static partial void Release(nint value);

    // Query this public certificate directly. A trust record can exist independently of its keychain item.
    internal static bool HasAdminTrustSettings(X509Certificate2 certificate)
    {
        const uint adminDomain = 1;
        const int itemNotFound = -25300;
        const int noTrustSettings = -25263;
        var status = CopyTrustSettings(certificate.Handle, adminDomain, out var settings);
        GC.KeepAlive(certificate);
        if (settings != 0)
        {
            Release(settings);
        }

        return status switch
        {
            0 => true,
            itemNotFound or noTrustSettings => false,
            _ => throw new IOException($"Could not verify macOS admin trust settings (status {status})."),
        };
    }

    // Where an entry's name starts in what the system returns for it, and where its length is.
    private const int EntryNameLength = 18;
    private const int EntryName = 21;

    // On an Intel Mac the entries that know a 64-bit file number carry a suffix; on Apple silicon they are the
    // only ones there are. The layouts above are the same on both.
    private static readonly bool Intel = RuntimeInformation.ProcessArchitecture switch
    {
        Architecture.Arm64 => false,
        Architecture.X64 => true,
        var other => throw new PlatformNotSupportedException($"The installer does not know how files are described on {other}."),
    };

    // Never given the flag that creates a file, so the third argument the system would then read is never needed.
    [LibraryImport(SystemLibrary, EntryPoint = "open", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    public static partial int Open(string path, int flags);

    [LibraryImport(SystemLibrary, EntryPoint = "openat", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    public static partial int OpenAt(int directory, string name, int flags);

    [LibraryImport(SystemLibrary, EntryPoint = "flock", SetLastError = true)]
    public static partial int Lock(int descriptor, int operation);

    [LibraryImport(SystemLibrary, EntryPoint = "unlinkat", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    public static partial int UnlinkAt(int directory, string name, int flags);

    [LibraryImport(SystemLibrary, EntryPoint = "closedir")]
    public static partial int CloseListing(nint listing);

    public static int Status(int descriptor, out FileStatus status) =>
        Intel ? StatusOnIntel(descriptor, out status) : StatusOnArm(descriptor, out status);

    /// <summary>Takes over the descriptor: closing the listing closes it.</summary>
    public static nint ListingOf(int descriptor) => Intel ? ListingOnIntel(descriptor) : ListingOnArm(descriptor);

    /// <summary>The next name in a listing, or null at its end. The two entries every directory has are left out.</summary>
    public static string? NextName(nint listing)
    {
        while (true)
        {
            var entry = Intel ? NextOnIntel(listing) : NextOnArm(listing);
            if (entry == 0)
            {
                return Marshal.GetLastPInvokeError() == 0 ? null : throw new IOException($"A directory could not be listed (error {Marshal.GetLastPInvokeError()}).");
            }

            var name = Marshal.PtrToStringUTF8(entry + EntryName, (ushort)Marshal.ReadInt16(entry, EntryNameLength));
            if (name is not ("." or ".."))
            {
                return name;
            }
        }
    }

    internal static int LinkStatus(string path, out FileStatus status) =>
        Intel ? LinkStatusIntel(path, out status) : LinkStatusArm(path, out status);

    [LibraryImport(SystemLibrary, EntryPoint = "lstat", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int LinkStatusArm(string path, out FileStatus status);

    [LibraryImport(SystemLibrary, EntryPoint = "lstat$INODE64", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int LinkStatusIntel(string path, out FileStatus status);

    [LibraryImport(SystemLibrary, EntryPoint = "fstat", SetLastError = true)]
    private static partial int StatusOnArm(int descriptor, out FileStatus status);

    [LibraryImport(SystemLibrary, EntryPoint = "fstat$INODE64", SetLastError = true)]
    private static partial int StatusOnIntel(int descriptor, out FileStatus status);

    [LibraryImport(SystemLibrary, EntryPoint = "fdopendir", SetLastError = true)]
    private static partial nint ListingOnArm(int descriptor);

    [LibraryImport(SystemLibrary, EntryPoint = "fdopendir$INODE64", SetLastError = true)]
    private static partial nint ListingOnIntel(int descriptor);

    [LibraryImport(SystemLibrary, EntryPoint = "readdir", SetLastError = true)]
    private static partial nint NextOnArm(nint listing);

    [LibraryImport(SystemLibrary, EntryPoint = "readdir$INODE64", SetLastError = true)]
    private static partial nint NextOnIntel(nint listing);

    [LibraryImport(SystemLibrary, EntryPoint = "mkdirat", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int MakeDirectory(int parent, string name, ushort mode);

    [LibraryImport(SystemLibrary, EntryPoint = "renameat", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int Rename(int parent, string from, int destination, string to);

    [LibraryImport(SystemLibrary, EntryPoint = "renameatx_np", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int RenameExclusiveAt(int parent, string from, int destination, string to, uint flags);

    [LibraryImport(SystemLibrary, EntryPoint = "symlinkat", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int Symlink(string target, int parent, string name);

    [LibraryImport(SystemLibrary, EntryPoint = "readlinkat", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial nint ReadLink(int parent, string name, Span<byte> buffer, nuint length);

    [LibraryImport(SystemLibrary, EntryPoint = "fchmod", SetLastError = true)]
    internal static partial int Chmod(int fd, ushort mode);

    [LibraryImport(SystemLibrary, EntryPoint = "fchown", SetLastError = true)]
    internal static partial int Chown(int fd, uint owner, uint group);

    [LibraryImport(SystemLibrary, EntryPoint = "geteuid", SetLastError = true)]
    internal static partial int EffectiveUser();

    [LibraryImport(SystemLibrary, EntryPoint = "getpeereid", SetLastError = true)]
    internal static partial int PeerIdentity(int socket, out uint uid, out uint gid);

    [LibraryImport(SystemLibrary, EntryPoint = "dup", SetLastError = true)]
    internal static partial int Duplicate(int fd);

    [LibraryImport(SystemLibrary, EntryPoint = "getpwuid")]
    private static partial nint PasswdByUid(uint uid);

    internal static string? TryGetUserName(uint uid)
    {
        var entry = PasswdByUid(uid);
        if (entry == 0)
        {
            return null;
        }

        var namePtr = Marshal.ReadIntPtr(entry, 0);
        return namePtr == 0 ? null : Marshal.PtrToStringUTF8(namePtr);
    }

    [LibraryImport(SystemLibrary, EntryPoint = "pread", SetLastError = true)]
    private static partial nint PReadRaw(SafeFileHandle file, ref byte buffer, nuint count, long offset);

    internal static int ReadAt(SafeFileHandle file, Span<byte> buffer, long offset)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        if (buffer.IsEmpty)
        {
            return 0;
        }

        const int interrupted = 4;
        while (true)
        {
            var result = PReadRaw(file, ref MemoryMarshal.GetReference(buffer), (nuint)buffer.Length, offset);
            if (result >= 0)
            {
                return (int)result;
            }

            var error = Marshal.GetLastPInvokeError();
            if (error != interrupted)
            {
                throw new IOException($"Filesystem operation refused (errno {error}).");
            }
        }
    }

    // Darwin arm64 puts the variadic mode on the stack, x64 passes it in the fourth register.
    [LibraryImport(SystemLibrary, EntryPoint = "openat", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int CreateAt(int parent, string name, int flags, int intelMode, int pad1, int pad2, int pad3, int pad4, int armMode);
}
