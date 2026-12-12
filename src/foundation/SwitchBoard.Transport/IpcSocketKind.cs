namespace SwitchBoard.Transport;

/// <summary>
/// Distinct Unix domain sockets enforcing privilege boundaries across SwitchBoard programs.
/// </summary>
public enum IpcSocketKind
{
    RootDaemon = 1,
    RootLocal = 2,
    DaemonControl = 3,
}
