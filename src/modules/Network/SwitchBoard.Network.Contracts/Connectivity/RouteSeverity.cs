namespace SwitchBoard.Network.Contracts.Connectivity;

/// <summary>
/// How much a finding about this Mac's routes matters. There are two levels and no more, with the names the
/// leak audit gives its own, so that a person reads one scale on both pages.
/// </summary>
public enum RouteSeverity
{
    /// <summary>
    /// It takes addresses of the Internet past the tunnel now, keeps them on a link, or the gateway is another
    /// machine than it was.
    /// </summary>
    Now = 1,

    /// <summary>
    /// Nothing of the Internet goes past the tunnel by it over the network this Mac is on. An honest network, a
    /// second tunnel, or a router among its own machines leaves it standing for good, and it is worth knowing.
    /// </summary>
    WorthKnowing = 2,
}
