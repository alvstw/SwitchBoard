using System.Net.Sockets;
using SwitchBoard.Transport;
using static SwitchBoard.Root.MacOS.Native.DarwinNative;

namespace SwitchBoard.Root.MacOS.Ipc;

public sealed class MacPeerAuthenticator(uint expectedServiceUid) : IPeerAuthenticator
{
    // SECURITY INVARIANT: INV-IPC-PEER-AUTH
    // SECURITY INVARIANT: INV-ROOT-PEERCRED
    // Only kernel credentials identify the peer. The supplementary group list in xucred is truncated.
    public PeerIdentity? Authenticate(Socket socket, IpcSocketKind socketKind)
    {
        Span<byte> credentials = stackalloc byte[XucredSize];
        Span<byte> process = stackalloc byte[sizeof(int)];
        uint size = XucredSize;
        uint pidSize = sizeof(int);
        var fd = (int)socket.Handle;
        if (GetSocketOption(fd, SolLocal, LocalPeerCred, credentials, ref size) != 0 ||
            size != XucredSize || BitConverter.ToUInt32(credentials) != 0 ||
            GetSocketOption(fd, SolLocal, LocalPeerPid, process, ref pidSize) != 0 ||
            pidSize != sizeof(int) || BitConverter.ToInt32(process) <= 0)
        {
            return null;
        }

        GC.KeepAlive(socket);
        var uid = BitConverter.ToUInt32(credentials[4..]);
        var allowed = socketKind switch
        {
            IpcSocketKind.RootDaemon => uid != 0 && uid == expectedServiceUid,
            IpcSocketKind.RootLocal => uid == 0 || IsOperator(uid),
            _ => false,
        };

        return allowed ? new PeerIdentity(uid, BitConverter.ToInt32(process)) : null;
    }

    private static bool IsOperator(uint uid)
    {
        Span<byte> user = stackalloc byte[16];
        Span<byte> group = stackalloc byte[16];
        return UserUuid(uid, user) == 0 && GroupUuid("_switchboard_ops", group) == 0 &&
            CheckMembership(user, group, out var member) == 0 && member == 1;
    }
}
