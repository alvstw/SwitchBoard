namespace SwitchBoard.Network.Contracts.Connectivity;

/// <summary>
/// What a probe's answers come to, settled over time. One answer decides nothing: a signal falls after three
/// failures in a row and rises after two successes in a row.
/// </summary>
public enum SignalReading
{
    /// <summary>
    /// The probe is not being asked, on purpose: its question does not apply now, or someone switched it off. It
    /// is left out of the diagnosis and does not make it unclear.
    /// </summary>
    NotAsked = 0,

    /// <summary>There are not enough fresh answers to say. Unknown never counts as down.</summary>
    Unknown = 1,

    Up = 2,

    Down = 3,

    /// <summary>
    /// Down, and something else answered in place of what was asked. Only the daemon's own check of the direct
    /// path can find this: it is how a sign-in page is told from an outage.
    /// </summary>
    Intercepted = 4,
}
