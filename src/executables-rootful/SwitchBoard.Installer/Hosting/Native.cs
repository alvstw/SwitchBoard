using System.Runtime.InteropServices;

namespace SwitchBoard.Installer.Hosting;

/// <summary>
/// What the system reports about an open file, read from the descriptor itself. Only the fields the installer
/// decides by are named; the rest of the 144 bytes is the system's.
/// </summary>
[StructLayout(LayoutKind.Explicit, Size = 144)]
internal struct FileStatus
{
    private const int KindMask = 0xF000;

    [FieldOffset(4)]
    public ushort Mode;

    [FieldOffset(6)]
    public ushort Links;

    [FieldOffset(96)]
    public long Size;

    public readonly bool IsRegularFile => (Mode & KindMask) == 0x8000;

    public readonly bool IsDirectory => (Mode & KindMask) == 0x4000;

    public readonly string Kind => (Mode & KindMask) switch
    {
        0x8000 => "a regular file",
        0x4000 => "a directory",
        0xA000 => "a symbolic link",
        0x1000 => "a named pipe",
        0xC000 => "a socket",
        0x2000 or 0x6000 => "a device",
        _ => "something that is not a file",
    };
}

/// <summary>
/// The system calls the installer makes directly, because the class library has no way to ask for them: a
/// rename in one step, and opening, listing, and removing without ever following a symbolic link. Nothing here
/// is found at run time by a name that was computed: each is a fixed entry of the system's own library.
/// </summary>
internal static partial class Native
{
    public const int ReadOnly = 0x0000;
    public const int NonBlocking = 0x0004;
    public const int NoFollow = 0x0100;
    public const int DirectoryOnly = 0x0010_0000;
    public const int CloseOnExec = 0x0100_0000;

    /// <summary>No symbolic link is allowed anywhere in the path, not only at its end.</summary>
    public const int NoFollowAnywhere = 0x2000_0000;

    public const int RemoveDirectory = 0x0080;

    public const int SharedLock = 1;
    public const int LockWithoutWaiting = 4;

    // SECURITY INVARIANT: the system's library is named by its full path. Named by its file name alone it is
    // searched for, and the search includes the directory the installer was started in: whoever could put a
    // file there would have their code run as root. NativeImportTests holds every import to this.
    private const string SystemLibrary = "/usr/lib/libSystem.B.dylib";

    public const int NotPermitted = 1;
    public const int NoSuchEntry = 2;
    public const int AccessDenied = 13;
    public const int NotADirectory = 20;
    public const int IsADirectory = 21;
    public const int WouldBlock = 35;
    public const int SymbolicLinkMet = 62;
    public const int NotEmpty = 66;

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

    [LibraryImport(SystemLibrary, EntryPoint = "rename", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    public static partial int Rename(string from, string to);

    // Never given the flag that creates a file, so the third argument the system would then read is never needed.
    [LibraryImport(SystemLibrary, EntryPoint = "open", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    public static partial int Open(string path, int flags);

    [LibraryImport(SystemLibrary, EntryPoint = "openat", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    public static partial int OpenAt(int directory, string name, int flags);

    [LibraryImport(SystemLibrary, EntryPoint = "close")]
    public static partial int Close(int descriptor);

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
}
