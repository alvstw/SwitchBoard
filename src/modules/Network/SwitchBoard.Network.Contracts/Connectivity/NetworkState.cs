namespace SwitchBoard.Network.Contracts.Connectivity;

/// <summary>The state the broker keeps the network in, as the monitor reads it.</summary>
public enum NetworkState
{
    /// <summary>There is no broker to ask yet, so the state is left out of the diagnosis.</summary>
    NotAsked = 0,

    /// <summary>The broker did not answer.</summary>
    Unknown = 1,

    /// <summary>A person stopped the network. Traffic leaves directly.</summary>
    Stopped = 2,

    /// <summary>The guard is on and the engine is away. Traffic is refused.</summary>
    Sealed = 3,

    /// <summary>The guard is on and the engine holds the traffic.</summary>
    Running = 4,
}
