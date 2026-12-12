using SwitchBoard.Transport;

namespace SwitchBoard.Root.MacOS.Ipc;

public sealed record UdsRequestContext(IpcSocketKind SocketKind, PeerIdentity Peer, IpcRequestFrame Request);
