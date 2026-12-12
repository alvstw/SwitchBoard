namespace SwitchBoard.Network.Contracts.Connectivity;

/// <summary>
/// How far the network monitor goes when a verified fault occurs.
/// </summary>
public enum RecoveryMode
{
    Off = 1,
    Watch = 2,
    Auto = 3,
}
