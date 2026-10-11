using System.Net;
using System.Runtime.InteropServices;

namespace SwitchBoard.Transport;

/// <summary>
/// What a socket that was handed to this program is: its kind, the address it is bound to, and its port.
/// </summary>
/// <remarks>
/// The socket is launchd's and then the server's, so it is asked about and never held: two calls to the system
/// that can only read. Nothing here can open, connect, close, or change a socket, and the library names no
/// type that could.
/// </remarks>
/// <param name="IsTcp">Whether it is a stream socket.</param>
/// <param name="Address">The address it is bound to, when it is an Internet address.</param>
/// <param name="Port">The port it is bound to.</param>
public readonly partial record struct HandedSocket(bool IsTcp, IPAddress? Address, int Port)
{
    // As a Mac lays out an address: its own length, its family, the port in network order, then the address.
    private const int AddressBytes = 128;
    private const int FamilyAt = 1;
    private const int PortAt = 2;
    private const byte InternetFamily = 2;
    private const int InternetAddressAt = 4;
    private const int InternetAddressLength = 4;
    private const byte Internet6Family = 30;
    private const int Internet6AddressAt = 8;
    private const int Internet6AddressLength = 16;

    private const int SocketLevel = 0xffff;
    private const int KindOption = 0x1008;
    private const int StreamKind = 1;

    /// <summary>Reads what a handle is. Null when it is no socket, with the system's number for why.</summary>
    public static HandedSocket? Read(int handle, out int error)
    {
        error = 0;
        Span<byte> address = stackalloc byte[AddressBytes];
        var length = (uint)AddressBytes;
        var kind = 0;
        var kindLength = (uint)sizeof(int);
        if (NameOf(handle, ref MemoryMarshal.GetReference(address), ref length) != 0
            || OptionOf(handle, SocketLevel, KindOption, ref kind, ref kindLength) != 0)
        {
            error = Marshal.GetLastPInvokeError();
            return null;
        }

        var port = (address[PortAt] << 8) | address[PortAt + 1];
        var bound = address[FamilyAt] switch
        {
            InternetFamily when length >= InternetAddressAt + InternetAddressLength => new IPAddress(address.Slice(InternetAddressAt, InternetAddressLength)),
            Internet6Family when length >= Internet6AddressAt + Internet6AddressLength => new IPAddress(address.Slice(Internet6AddressAt, Internet6AddressLength)),
            _ => null,
        };

        return new HandedSocket(kind == StreamKind, bound, bound is null ? 0 : port);
    }

    [LibraryImport(SystemLibrary.Path, EntryPoint = "getsockname", SetLastError = true)]
    private static partial int NameOf(int socket, ref byte address, ref uint length);

    [LibraryImport(SystemLibrary.Path, EntryPoint = "getsockopt", SetLastError = true)]
    private static partial int OptionOf(int socket, int level, int option, ref int value, ref uint length);
}
