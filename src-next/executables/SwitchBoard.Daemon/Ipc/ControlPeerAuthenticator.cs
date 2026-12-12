using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace SwitchBoard.Daemon.Ipc;

internal static partial class ControlPeerAuthenticator
{
    private const string LibSystem = "/usr/lib/libSystem.B.dylib";
    private const int XucredSize = 76;

    // SECURITY INVARIANT: INV-LOCAL-PEERCRED
    // The kernel supplies the uid. Libinfo resolves nested memberships beyond xucred's truncated group list.
    internal static uint? Authenticate(Socket socket, bool allowOwnUid)
    {
        Span<byte> credentials = stackalloc byte[XucredSize];
        uint size = XucredSize;
        if (GetSocketOption(socket.SafeHandle, 0, 0x001, credentials, ref size) != 0 ||
            size != XucredSize || BitConverter.ToUInt32(credentials) != 0)
            return null;

        var uid = BitConverter.ToUInt32(credentials[4..]);
        return IsOperator(uid, allowOwnUid) ? uid : null;
    }

    internal static bool IsOperator(uint uid, bool allowOwnUid)
    {
        if (uid == 0 || allowOwnUid && uid == GetEffectiveUid()) return true;
        Span<byte> user = stackalloc byte[16];
        Span<byte> group = stackalloc byte[16];
        return UserUuid(uid, user) == 0 && GroupUuid("_switchboard_ops", group) == 0 &&
            CheckMembership(user, group, out var member) == 0 && member == 1;
    }

    [LibraryImport(LibSystem, EntryPoint = "geteuid")]
    internal static partial uint GetEffectiveUid();

    [LibraryImport(LibSystem, EntryPoint = "getsockopt")]
    private static partial int GetSocketOption(SafeSocketHandle socket, int level, int option, Span<byte> value, ref uint length);

    [LibraryImport(LibSystem, EntryPoint = "mbr_uid_to_uuid")]
    private static partial int UserUuid(uint uid, Span<byte> uuid);

    [LibraryImport(LibSystem, EntryPoint = "mbr_group_name_to_uuid", StringMarshalling = StringMarshalling.Utf8)]
    private static partial int GroupUuid(string name, Span<byte> uuid);

    [LibraryImport(LibSystem, EntryPoint = "mbr_check_membership")]
    private static partial int CheckMembership(ReadOnlySpan<byte> user, ReadOnlySpan<byte> group, out int member);
}
