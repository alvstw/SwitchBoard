namespace SwitchBoard.Network.Contracts.Connectivity;

/// <summary>
/// How far the monitor goes when it finds a fault. The third mode, in which what a diagnosis calls for is done,
/// is designed and not built: there is no value for it until there is something that does it.
/// </summary>
public enum RecoveryMode
{
    /// <summary>No probe is asked.</summary>
    Off = 0,

    /// <summary>Probes are asked, signals settled, and diagnoses made. What would follow is recorded, and not done.</summary>
    Watch = 1,
}
