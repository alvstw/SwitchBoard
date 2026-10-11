namespace SwitchBoard.Network.Contracts.Connectivity;

/// <summary>What the signals say together. The first of these that applies, in this order, is the diagnosis.</summary>
public enum Diagnosis
{
    /// <summary>A person stopped the network. It is not a fault.</summary>
    Stopped = 1,

    /// <summary>The network is started and the guard is not in force.</summary>
    Unguarded = 2,

    /// <summary>The engine is gone, or its controller has been silent for too long.</summary>
    EngineDown = 3,

    /// <summary>The engine runs and does not hold the traffic, though its own settings say the tunnel is on.</summary>
    TunnelDown = 4,

    /// <summary>The Mac has just woken or changed network, or the engine has just started. Failures are not counted yet.</summary>
    Settling = 5,

    /// <summary>There is no physical interface that is up with an address and a gateway.</summary>
    OfflineNoLink = 6,

    /// <summary>Something answers in place of the Internet: a network that wants a sign-in first.</summary>
    OfflineSignInPage = 7,

    /// <summary>The network outside the tunnel does not answer. No restart helps.</summary>
    OfflineNoInternet = 8,

    /// <summary>The exit in use is dead and another works.</summary>
    ExitDown = 9,

    /// <summary>No exit works, though the network outside the tunnel does.</summary>
    ExitsStalled = 10,

    /// <summary>The exits work and a program's request still does not come back.</summary>
    PathBroken = 11,

    /// <summary>Everything that is asked is up.</summary>
    Online = 12,

    /// <summary>The signals fit none of the above.</summary>
    Unclear = 13,
}
