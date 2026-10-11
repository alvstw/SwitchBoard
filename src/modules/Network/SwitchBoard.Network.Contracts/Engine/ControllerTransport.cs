namespace SwitchBoard.Network.Contracts.Engine;

/// <summary>How SwitchBoard itself reaches the engine's controller.</summary>
public enum ControllerTransport
{
    Unknown = 0,

    /// <summary>A Unix socket. Who may use it is decided by the permissions of the directory it lives in.</summary>
    UnixSocket = 1,

    /// <summary>A TCP port on the loopback interface. Every local process can connect to it.</summary>
    LoopbackTcp = 2,
}
