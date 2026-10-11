using System.Runtime.InteropServices;
using System.Text;

namespace SwitchBoard.Network.MacOS.Routes;

/// <summary>What one call into macOS answered: a value, or the number of the error it failed with.</summary>
/// <param name="Value">What it answered. Meaningless when <paramref name="Error"/> is not zero.</param>
/// <param name="Error">Zero, or the system's error number, or one of this adapter's own, which are below zero.</param>
internal readonly record struct SystemAnswer<T>(T Value, int Error)
{
    public bool Failed => Error != 0;
}

/// <summary>Asks the kernel for its route table, as bytes, and never for more than <paramref name="most"/> of them.</summary>
internal delegate SystemAnswer<byte[]> RouteTableCall(int most);

/// <summary>Asks what the interface of a number is called. No such interface is null.</summary>
internal delegate string? InterfaceNameCall(int index);

/// <summary>Reads one value of the kernel's by its name, as bytes, and never more than <paramref name="most"/> of them.</summary>
internal delegate SystemAnswer<byte[]> KernelValueCall(string name, int most);

/// <summary>
/// The calls this adapter makes into the kernel for this Mac's routes, each one a read, and each behind a
/// delegate so that a test can answer in its place. Nothing here starts a program, opens a connection, sends a
/// packet, or changes a route: the one call that could set a value is never given one.
/// </summary>
/// <remarks>
/// Every signature and constant was verified against the headers of the macOS SDK (MacOSX.sdk 27.0 of Xcode, on
/// macOS 27.0.1), compiled for arm64 and for x86_64 with a static assertion for each: sys/sysctl.h for
/// <c>sysctl</c>, <c>sysctlbyname</c>, and CTL_NET; sys/socket.h for PF_ROUTE and NET_RT_DUMP2; net/if.h for
/// <c>if_indextoname</c> and IF_NAMESIZE; sys/errno.h for the error numbers.
/// </remarks>
internal static partial class MacRouting
{
    public const int NotPermitted = 1;
    public const int NotEnoughRoom = 12;
    public const int AccessDenied = 13;

    /// <summary>
    /// The kernel says its table needs more room than is ever given. No error of the system's is below zero,
    /// so this cannot be taken for one.
    /// </summary>
    public const int LargerThanIsRead = -2;

    // sys/sysctl.h and sys/socket.h: the name the whole table is asked by, for every family of address.
    private const int Network = 4;
    private const int Routing = 17;
    private const int EveryFamily = 0;
    private const int DumpWithParents = 7;

    // net/if.h: the room a name of an interface takes, its ending zero included.
    private const int NameRoom = 16;

    // The table can grow between asking how large it is and asking for it. It is asked again, and not for ever.
    private const int Attempts = 3;

    // SECURITY INVARIANT: nothing is allocated from a size the kernel reports without a bound. A table that
    // needs more than the bound is not read at all, and is said as too much: it is never cut to fit, because a
    // table cut in the middle of a record would be read as whatever its first part happens to say.
    public static SystemAnswer<byte[]> RouteTable(int most)
    {
        ReadOnlySpan<int> name = [Network, Routing, 0, EveryFamily, DumpWithParents, 0];
        for (var attempt = 0; attempt < Attempts; attempt++)
        {
            nuint needed = 0;
            if (KernelValueSize(name, (uint)name.Length, 0, ref needed, 0, 0) != 0)
            {
                return new SystemAnswer<byte[]>([], ErrorOrUnknown());
            }

            if (needed > (nuint)most)
            {
                return new SystemAnswer<byte[]>([], LargerThanIsRead);
            }

            // Some room beyond what it said, for what was added since, and never beyond the bound.
            var room = (int)Math.Min((nuint)most, needed + (needed / 4) + 4096);
            var buffer = new byte[room];
            var length = (nuint)room;
            if (KernelValue(name, (uint)name.Length, buffer, ref length, 0, 0) == 0)
            {
                return length <= (nuint)room
                    ? new SystemAnswer<byte[]>(buffer[..(int)length], 0)
                    : new SystemAnswer<byte[]>([], LargerThanIsRead);
            }

            var error = ErrorOrUnknown();
            if (error != NotEnoughRoom)
            {
                return new SystemAnswer<byte[]>([], error);
            }
        }

        return new SystemAnswer<byte[]>([], NotEnoughRoom);
    }

    // What the system hands back is read as input: a name that has no end in its room, or holds anything but
    // plain printable ASCII, is no name.
    public static string? InterfaceName(int index)
    {
        if (index <= 0)
        {
            return null;
        }

        Span<byte> name = stackalloc byte[NameRoom];
        name.Clear();
        if (InterfaceNameOf((uint)index, name) == 0)
        {
            return null;
        }

        var ends = name.IndexOf((byte)0);
        if (ends <= 0)
        {
            return null;
        }

        foreach (var character in name[..ends])
        {
            if (character is < 0x21 or > 0x7e)
            {
                return null;
            }
        }

        return Encoding.ASCII.GetString(name[..ends]);
    }

    public static SystemAnswer<byte[]> KernelValue(string name, int most)
    {
        var buffer = new byte[most];
        var length = (nuint)buffer.Length;

        // A value longer than the buffer fails with "not enough room", and nothing of it is taken.
        return KernelValueByName(name, buffer, ref length, 0, 0) == 0 && length <= (nuint)buffer.Length
            ? new SystemAnswer<byte[]>(buffer[..(int)length], 0)
            : new SystemAnswer<byte[]>([], ErrorOrUnknown());
    }

    // A call that failed and left no error number is still a call that failed.
    private static int ErrorOrUnknown() => Marshal.GetLastPInvokeError() is var error and not 0 ? error : -1;

    // int sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen), sys/sysctl.h.
    // Asked with no buffer it answers how much room the value needs. Nothing is ever given as a new value.
    [LibraryImport(MacLibraries.System, EntryPoint = "sysctl", SetLastError = true)]
    private static partial int KernelValueSize(ReadOnlySpan<int> name, uint nameLength, nint value, ref nuint length, nint newValue, nuint newLength);

    [LibraryImport(MacLibraries.System, EntryPoint = "sysctl", SetLastError = true)]
    private static partial int KernelValue(ReadOnlySpan<int> name, uint nameLength, Span<byte> value, ref nuint length, nint newValue, nuint newLength);

    // int sysctlbyname(const char *, void *oldp, size_t *oldlenp, void *newp, size_t newlen), sys/sysctl.h.
    [LibraryImport(MacLibraries.System, EntryPoint = "sysctlbyname", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int KernelValueByName(string name, Span<byte> value, ref nuint length, nint newValue, nuint newLength);

    // char *if_indextoname(unsigned int ifindex, char *ifname), net/if.h. The buffer has IF_NAMESIZE bytes; it
    // answers null when there is no such interface.
    [LibraryImport(MacLibraries.System, EntryPoint = "if_indextoname")]
    private static partial nint InterfaceNameOf(uint index, Span<byte> name);
}
