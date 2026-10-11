namespace SwitchBoard.Network.Domain.Connectivity;

/// <summary>
/// Something that happened to the Mac, the engine, or the monitor, or was noticed in passing. A trigger is never
/// evidence: it makes the monitor ask every probe at once. The ones that say the world changed also make it
/// forget what it knew and wait before it counts a failure.
/// </summary>
public enum Trigger
{
    /// <summary>The Mac slept and woke.</summary>
    MachineWoke = 1,

    /// <summary>Addresses, gateways, or the primary interface changed.</summary>
    MachineNetworkChanged = 2,

    /// <summary>The engine's controller began to answer. Its first requests are slow.</summary>
    EngineStarted = 3,

    /// <summary>Data is going up through the engine and none is coming down.</summary>
    PassiveTraffic = 4,

    /// <summary>The engine reports failed connections in bursts.</summary>
    PassiveErrors = 5,

    /// <summary>
    /// The monitor itself did not run for a while: its process was held up. Deadlines ran out in that time for
    /// no fault of what was asked, so what it heard across the gap is not to be believed.
    /// </summary>
    MonitorStalled = 6,
}
