using System.Net.Sockets;
using SwitchBoard.Transport;

namespace SwitchBoard.Root.MacOS.Ipc;

public interface IPeerAuthenticator
{
    PeerIdentity? Authenticate(Socket socket, IpcSocketKind socketKind);
}
