using System.Runtime.InteropServices;

namespace SwitchBoard.Root.MacOS.Native;

[StructLayout(LayoutKind.Explicit, Size = 144)]
internal struct FileStatus
{
    [FieldOffset(0)] internal int Device;
    [FieldOffset(4)] internal ushort Mode;
    [FieldOffset(6)] internal ushort Links;
    [FieldOffset(8)] internal ulong Inode;
    [FieldOffset(16)] internal uint Owner;
    [FieldOffset(20)] internal uint Group;
    [FieldOffset(96)] internal long Size;

    internal readonly bool IsRegularFile => (Mode & 0xf000) == 0x8000;
    internal readonly bool IsSocket => (Mode & 0xf000) == 0xc000;
}

[StructLayout(LayoutKind.Sequential)]
internal struct PollDescriptor
{
    internal int Descriptor;
    internal short Events;
    internal short Returned;
}

internal static unsafe partial class DarwinNative
{
    // SECURITY INVARIANT: Load only the system libraries at their absolute paths.
    private const string SystemLibrary = "/usr/lib/libSystem.B.dylib";
    internal const string CoreFoundation = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation";
    internal const string SystemConfiguration = "/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration";

    internal const int NonBlocking = 4;
    internal const int NoFollow = 0x100;
    internal const int DirectoryOnly = 0x100000;
    internal const int CloseOnExec = 0x1000000;
    internal const int NoFollowAnywhere = 0x20000000;
    internal const int SolLocal = 0;
    internal const int LocalPeerCred = 1;
    internal const int LocalPeerPid = 2;
    internal const int XucredSize = 76;

    private static readonly bool Intel = RuntimeInformation.ProcessArchitecture switch
    {
        Architecture.X64 => true,
        Architecture.Arm64 => false,
        _ => throw new PlatformNotSupportedException(),
    };

    internal static int Status(int fd, out FileStatus status) =>
        Intel ? StatusIntel(fd, out status) : StatusArm(fd, out status);

    internal static int LinkStatus(string path, out FileStatus status) =>
        Intel ? LinkStatusIntel(path, out status) : LinkStatusArm(path, out status);

    internal static nint Listing(int fd) => Intel ? ListingIntel(fd) : ListingArm(fd);
    internal static nint Next(nint listing) => Intel ? NextIntel(listing) : NextArm(listing);

    // Darwin passes the first variadic argument in a register on x64 and on the stack on arm64.
    internal static int Fcntl(int fd, int command, int value = 0) =>
        FileControl(fd, command, value, 0, 0, 0, 0, 0, value);

    internal static int Ioctl(int fd, nuint command, Span<byte> buffer)
    {
        fixed (byte* pointer = buffer)
        {
            return Control(fd, command, pointer, 0, 0, 0, 0, 0, pointer);
        }
    }

    [LibraryImport(SystemLibrary, EntryPoint = "open", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int Open(string path, int flags);

    [LibraryImport(SystemLibrary, EntryPoint = "openat", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int OpenAt(int parent, string name, int flags);

    [LibraryImport(SystemLibrary, EntryPoint = "openat", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int CreateAt(int parent, string name, int flags, int intelMode, int p1, int p2, int p3, int p4, int armMode);

    [LibraryImport(SystemLibrary, EntryPoint = "close", SetLastError = true)]
    internal static partial int Close(int fd);

    [LibraryImport(SystemLibrary, EntryPoint = "read", SetLastError = true)]
    internal static partial nint Read(int fd, Span<byte> bytes, nuint length);

    [LibraryImport(SystemLibrary, EntryPoint = "write", SetLastError = true)]
    internal static partial nint Write(int fd, ReadOnlySpan<byte> bytes, nuint length);

    [LibraryImport(SystemLibrary, EntryPoint = "fsync", SetLastError = true)]
    internal static partial int Sync(int fd);

    [LibraryImport(SystemLibrary, EntryPoint = "fstat", SetLastError = true)]
    internal static partial int StatusArm(int fd, out FileStatus status);

    [LibraryImport(SystemLibrary, EntryPoint = "fstat$INODE64", SetLastError = true)]
    internal static partial int StatusIntel(int fd, out FileStatus status);

    [LibraryImport(SystemLibrary, EntryPoint = "lstat", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int LinkStatusArm(string path, out FileStatus status);

    [LibraryImport(SystemLibrary, EntryPoint = "lstat$INODE64", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int LinkStatusIntel(string path, out FileStatus status);

    [LibraryImport(SystemLibrary, EntryPoint = "fchmod", SetLastError = true)]
    internal static partial int Fchmod(int fd, ushort mode);

    [LibraryImport(SystemLibrary, EntryPoint = "fchown", SetLastError = true)]
    internal static partial int Fchown(int fd, uint owner, uint group);

    [LibraryImport(SystemLibrary, EntryPoint = "unlink", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int Unlink(string path);

    [LibraryImport(SystemLibrary, EntryPoint = "unlinkat", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int UnlinkAt(int fd, string name, int flags);

    [LibraryImport(SystemLibrary, EntryPoint = "rename", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int Rename(string from, string to);

    [LibraryImport(SystemLibrary, EntryPoint = "renameat", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int RenameAt(int parent, string from, int destination, string to);

    [LibraryImport(SystemLibrary, EntryPoint = "symlink", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int Symlink(string target, string path);

    [LibraryImport(SystemLibrary, EntryPoint = "symlinkat", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int SymlinkAt(string target, int parent, string name);

    [LibraryImport(SystemLibrary, EntryPoint = "readlink", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial nint ReadLink(string path, Span<byte> bytes, nuint length);

    [LibraryImport(SystemLibrary, EntryPoint = "readlinkat", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial nint ReadLinkAt(int parent, string name, Span<byte> bytes, nuint length);

    [LibraryImport(SystemLibrary, EntryPoint = "mkdir", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int Mkdir(string path, ushort mode);

    [LibraryImport(SystemLibrary, EntryPoint = "mkdirat", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int MkdirAt(int parent, string name, ushort mode);

    [LibraryImport(SystemLibrary, EntryPoint = "chmod", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int Chmod(string path, ushort mode);

    [LibraryImport(SystemLibrary, EntryPoint = "chown", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int Chown(string path, uint owner, uint group);

    [LibraryImport(SystemLibrary, EntryPoint = "flock", SetLastError = true)]
    internal static partial int Lock(int fd, int operation);

    [LibraryImport(SystemLibrary, EntryPoint = "dup", SetLastError = true)]
    internal static partial int Duplicate(int fd);

    [LibraryImport(SystemLibrary, EntryPoint = "fdopendir", SetLastError = true)]
    internal static partial nint ListingArm(int fd);

    [LibraryImport(SystemLibrary, EntryPoint = "fdopendir$INODE64", SetLastError = true)]
    internal static partial nint ListingIntel(int fd);

    [LibraryImport(SystemLibrary, EntryPoint = "readdir", SetLastError = true)]
    internal static partial nint NextArm(nint listing);

    [LibraryImport(SystemLibrary, EntryPoint = "readdir$INODE64", SetLastError = true)]
    internal static partial nint NextIntel(nint listing);

    [LibraryImport(SystemLibrary, EntryPoint = "closedir", SetLastError = true)]
    internal static partial int CloseListing(nint listing);

    [LibraryImport(SystemLibrary, EntryPoint = "poll", SetLastError = true)]
    internal static partial int Poll(ref PollDescriptor poll, uint count, int timeout);

    [LibraryImport(SystemLibrary, EntryPoint = "poll", SetLastError = true)]
    internal static partial int Poll(Span<PollDescriptor> descriptors, uint count, int timeout);

    [LibraryImport(SystemLibrary, EntryPoint = "pipe", SetLastError = true)]
    internal static partial int Pipe(Span<int> descriptors);

    [LibraryImport(SystemLibrary, EntryPoint = "socket", SetLastError = true)]
    internal static partial int Socket(int family, int type, int protocol);

    [LibraryImport(SystemLibrary, EntryPoint = "connect", SetLastError = true)]
    internal static partial int Connect(int fd, ReadOnlySpan<byte> address, uint length);

    [LibraryImport(SystemLibrary, EntryPoint = "ioctl", SetLastError = true)]
    internal static partial int Control(int fd, nuint command, byte* intel, int p1, int p2, int p3, int p4, int p5, byte* arm);

    [LibraryImport(SystemLibrary, EntryPoint = "fcntl", SetLastError = true)]
    internal static partial int FileControl(int fd, int command, int intel, int p1, int p2, int p3, int p4, int p5, int arm);

    [LibraryImport(SystemLibrary, EntryPoint = "setsockopt", SetLastError = true)]
    internal static partial int SetSocketOption(int fd, int level, int option, ReadOnlySpan<byte> value, uint length);

    [LibraryImport(SystemLibrary, EntryPoint = "getsockopt", SetLastError = true)]
    internal static partial int GetSocketOption(int fd, int level, int option, Span<byte> value, ref uint length);

    [LibraryImport(SystemLibrary, EntryPoint = "if_nametoindex", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial uint InterfaceIndex(string name);

    [LibraryImport(SystemLibrary, EntryPoint = "if_indextoname", SetLastError = true)]
    internal static partial nint InterfaceName(uint index, Span<byte> nameBuffer);

    internal static string? TryGetInterfaceName(uint index)
    {
        if (index == 0)
        {
            return null;
        }

        Span<byte> buffer = stackalloc byte[16]; // IFNAMSIZ
        if (InterfaceName(index, buffer) == 0)
        {
            return null;
        }

        var nul = buffer.IndexOf((byte)0);
        var length = nul >= 0 ? nul : buffer.Length;
        return length == 0 ? null : System.Text.Encoding.ASCII.GetString(buffer[..length]);
    }

    [LibraryImport(SystemLibrary, EntryPoint = "proc_pidinfo", SetLastError = true)]
    internal static partial int ProcPidInfo(int pid, int flavor, ulong arg, Span<byte> buffer, int bufferSize);

    [LibraryImport(SystemLibrary, EntryPoint = "proc_pidinfo", SetLastError = true)]
    internal static partial int ProcPidInfoSize(int pid, int flavor, ulong arg, nint buffer, int bufferSize);

    [LibraryImport(SystemLibrary, EntryPoint = "proc_pidfdinfo", SetLastError = true)]
    internal static partial int ProcPidFdInfo(int pid, int fd, int flavor, Span<byte> buffer, int bufferSize);

    [LibraryImport(SystemLibrary, EntryPoint = "getifaddrs", SetLastError = true)]
    internal static partial int GetInterfaceAddresses(out nint addresses);

    [LibraryImport(SystemLibrary, EntryPoint = "freeifaddrs")]
    internal static partial void FreeInterfaceAddresses(nint addresses);

    [LibraryImport(SystemLibrary, EntryPoint = "kill", SetLastError = true)]
    internal static partial int Kill(int pid, int signal);

    [LibraryImport(SystemLibrary, EntryPoint = "getuid", SetLastError = true)]
    internal static partial uint GetUid();

    [LibraryImport(SystemLibrary, EntryPoint = "geteuid", SetLastError = true)]
    internal static partial uint GetEffectiveUid();

    [LibraryImport(SystemLibrary, EntryPoint = "mbr_uid_to_uuid", SetLastError = true)]
    internal static partial int UserUuid(uint uid, Span<byte> uuid);

    [LibraryImport(SystemLibrary, EntryPoint = "mbr_group_name_to_uuid", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int GroupUuid(string name, Span<byte> uuid);

    [LibraryImport(SystemLibrary, EntryPoint = "mbr_check_membership", SetLastError = true)]
    internal static partial int CheckMembership(ReadOnlySpan<byte> user, ReadOnlySpan<byte> group, out int member);

    [LibraryImport(SystemLibrary, EntryPoint = "sysctl", SetLastError = true)]
    internal static partial int Sysctl(ReadOnlySpan<int> name, uint count, Span<byte> result, ref nuint size, nint value, nuint length);

    [LibraryImport(CoreFoundation, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial nint CFStringCreateWithCString(nint allocator, string value, uint encoding);

    [LibraryImport(CoreFoundation)]
    internal static partial nint CFStringGetLength(nint value);

    [LibraryImport(CoreFoundation)]
    internal static partial byte CFStringGetCString(nint value, Span<byte> buffer, nint size, uint encoding);

    [LibraryImport(CoreFoundation)]
    internal static partial nuint CFStringGetTypeID();

    [LibraryImport(CoreFoundation)]
    internal static partial nuint CFGetTypeID(nint value);

    [LibraryImport(CoreFoundation)]
    internal static partial nuint CFDictionaryGetTypeID();

    [LibraryImport(CoreFoundation)]
    internal static partial nuint CFArrayGetTypeID();

    [LibraryImport(CoreFoundation)]
    internal static partial nuint CFBooleanGetTypeID();

    [LibraryImport(CoreFoundation)]
    internal static partial nuint CFNumberGetTypeID();

    [LibraryImport(CoreFoundation)]
    internal static partial nint CFNumberCreate(nint allocator, int type, in long value);

    [LibraryImport(CoreFoundation)]
    internal static partial byte CFNumberGetValue(nint number, int type, out long value);

    [LibraryImport(CoreFoundation)]
    internal static partial byte CFNumberIsFloatType(nint number);

    [LibraryImport(CoreFoundation)]
    internal static partial nint CFArrayCreate(nint allocator, ReadOnlySpan<nint> values, nint count, nint callbacks);

    [LibraryImport(CoreFoundation)]
    internal static partial nint CFArrayGetCount(nint array);

    [LibraryImport(CoreFoundation)]
    internal static partial nint CFArrayGetValueAtIndex(nint array, nint index);

    [LibraryImport(CoreFoundation)]
    internal static partial nint CFDictionaryCreateMutable(nint allocator, nint capacity, nint keys, nint values);

    [LibraryImport(CoreFoundation)]
    internal static partial void CFDictionarySetValue(nint dictionary, nint key, nint value);

    [LibraryImport(CoreFoundation)]
    internal static partial nint CFDictionaryGetValue(nint dictionary, nint key);

    [LibraryImport(CoreFoundation)]
    internal static partial nint CFDictionaryGetCount(nint dictionary);

    [LibraryImport(CoreFoundation)]
    internal static partial void CFDictionaryGetKeysAndValues(nint dictionary, Span<nint> keys, Span<nint> values);

    [LibraryImport(CoreFoundation)]
    internal static partial byte CFEqual(nint first, nint second);

    [LibraryImport(CoreFoundation)]
    internal static partial void CFRelease(nint value);

    [LibraryImport(CoreFoundation)]
    internal static partial nint CFPropertyListCreateData(nint allocator, nint value, nint format, nuint options, nint error);

    [LibraryImport(CoreFoundation)]
    internal static partial nint CFPropertyListCreateWithData(nint allocator, nint data, nuint options, nint format, nint error);

    [LibraryImport(CoreFoundation)]
    internal static partial nint CFDataCreate(nint allocator, ReadOnlySpan<byte> bytes, nint count);

    [LibraryImport(CoreFoundation)]
    internal static partial nint CFDataGetBytePtr(nint data);

    [LibraryImport(CoreFoundation)]
    internal static partial nint CFDataGetLength(nint data);

    [LibraryImport(SystemConfiguration)]
    internal static partial nint SCDynamicStoreCreateWithOptions(nint allocator, nint name, nint options, nint callback, nint context);

    [LibraryImport(SystemConfiguration)]
    internal static partial byte SCDynamicStoreAddValue(nint store, nint key, nint value);

    [LibraryImport(SystemConfiguration)]
    internal static partial byte SCDynamicStoreSetValue(nint store, nint key, nint value);

    [LibraryImport(SystemConfiguration)]
    internal static partial byte SCDynamicStoreRemoveValue(nint store, nint key);

    [LibraryImport(SystemConfiguration)]
    internal static partial nint SCDynamicStoreCopyValue(nint store, nint key);

    [LibraryImport(SystemConfiguration)]
    internal static partial nint SCPreferencesCreate(nint allocator, nint name, nint preferences);

    [LibraryImport(SystemConfiguration)]
    internal static partial byte SCPreferencesLock(nint preferences, byte wait);

    [LibraryImport(SystemConfiguration)]
    internal static partial byte SCPreferencesUnlock(nint preferences);

    [LibraryImport(SystemConfiguration)]
    internal static partial nint SCPreferencesGetValue(nint preferences, nint key);

    [LibraryImport(SystemConfiguration)]
    internal static partial nint SCPreferencesPathGetValue(nint preferences, nint path);

    [LibraryImport(SystemConfiguration)]
    internal static partial byte SCPreferencesPathSetValue(nint preferences, nint path, nint value);

    [LibraryImport(SystemConfiguration)]
    internal static partial byte SCPreferencesPathRemoveValue(nint preferences, nint path);

    [LibraryImport(SystemConfiguration)]
    internal static partial byte SCPreferencesCommitChanges(nint preferences);

    [LibraryImport(SystemConfiguration)]
    internal static partial byte SCPreferencesApplyChanges(nint preferences);

    [LibraryImport(SystemConfiguration)]
    internal static partial void SCPreferencesSynchronize(nint preferences);

    [LibraryImport(SystemConfiguration)]
    internal static partial int SCError();
}
