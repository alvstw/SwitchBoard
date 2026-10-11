using System.Runtime.InteropServices;

namespace SwitchBoard.Machine.MacOS.Tests.Posture;

/// <summary>
/// The same questions the adapter asks of macOS, asked another way, so that a test can hold what the adapter
/// read out of a structure to an answer that did not come out of that structure by the adapter's own numbers.
/// Each is a read, and each names the library by its full path. The layouts here are the runtime's: a struct
/// is declared field by field as the SDK's header declares it, and the runtime puts the fields where C does.
/// </summary>
internal static partial class AnotherWayOfAsking
{
    private const string System = "/usr/lib/libSystem.B.dylib";

    // ATTR_BIT_MAP_COUNT, ATTR_VOL_INFO, and ATTR_VOL_MOUNTFLAGS of sys/attr.h.
    internal const ushort AttributeGroups = 5;
    internal const uint OfTheVolume = 0x80000000;
    internal const uint ItsMountFlags = 0x00004000;

    /// <summary>
    /// MNT_VISFLAGMASK of sys/mount.h: the flags of a mount that statfs shows. Asked for as an attribute, a
    /// volume's flags may hold others that are the kernel's own.
    /// </summary>
    internal const uint FlagsThatAreShown = 0xDFF0F7FF;

    /// <summary>MNT_ROOTFS of sys/mount.h: the volume is the one the system was started from.</summary>
    internal const uint RootVolume = 0x00004000;

    /// <summary>
    /// How a volume is mounted, asked for as one of the volume's attributes: another call than the adapter's,
    /// with another answer, a length and then the flags, in which nothing is at the place the adapter reads.
    /// </summary>
    public static SystemAnswer<uint> MountFlags(string path)
    {
        var wanted = new AttributeList { Groups = AttributeGroups, OfTheVolume = OfTheVolume | ItsMountFlags };
        Span<byte> answer = stackalloc byte[2 * sizeof(uint)];
        if (Attributes(path, ref wanted, answer, (nuint)answer.Length, 0) != 0)
        {
            return new SystemAnswer<uint>(0, Marshal.GetLastPInvokeError() is var error and not 0 ? error : -1);
        }

        return BitConverter.ToUInt32(answer) == answer.Length
            ? new SystemAnswer<uint>(BitConverter.ToUInt32(answer[sizeof(uint)..]), 0)
            : new SystemAnswer<uint>(0, -1);
    }

    /// <summary>
    /// Who is in a group, by the plain form of the call, which answers from memory of its own and not into a
    /// buffer of the caller's. What it points at is read at once, on the thread that asked.
    /// </summary>
    public static IReadOnlyList<string>? GroupMembers(string group)
    {
        var found = PlainGroupByName(group);
        if (found == 0)
        {
            return null;
        }

        var members = new List<string>();
        var list = Marshal.PtrToStructure<GroupEntry>(found).Members;
        for (var index = 0; list != 0 && Marshal.ReadIntPtr(list, index * nint.Size) is var name and not 0; index++)
        {
            members.Add(Marshal.PtrToStringUTF8(name) ?? string.Empty);
        }

        return members;
    }

    /// <summary>struct attrlist of sys/attr.h: how many groups of attributes there are, and which of each group are asked for.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct AttributeList
    {
        public ushort Groups;
        public ushort Reserved;
        public uint Common;
        public uint OfTheVolume;
        public uint OfADirectory;
        public uint OfAFile;
        public uint OfAFork;
    }

    /// <summary>struct group of grp.h, field by field.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct GroupEntry
    {
        public nint Name;
        public nint Password;
        public uint Number;
        public nint Members;
    }

    // int getattrlist(const char *, void *attrList, void *attrBuf, size_t attrBufSize, unsigned int options), unistd.h.
    [LibraryImport(System, EntryPoint = "getattrlist", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int Attributes(string path, ref AttributeList wanted, Span<byte> answer, nuint size, uint options);

    // struct group *getgrnam(const char *), grp.h.
    [LibraryImport(System, EntryPoint = "getgrnam", StringMarshalling = StringMarshalling.Utf8)]
    private static partial nint PlainGroupByName(string name);
}
