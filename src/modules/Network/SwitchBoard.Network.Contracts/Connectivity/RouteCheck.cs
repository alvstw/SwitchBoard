namespace SwitchBoard.Network.Contracts.Connectivity;

/// <summary>
/// One thing that is looked at in this Mac's own route table, its gateway's neighbour entry, and the lease of
/// its primary link. Every reading says something about each of these: a finding, that it is in order, or that
/// it could not be told. Persisted nowhere; the numbers are still fixed.
/// </summary>
public enum RouteCheck
{
    /// <summary>Whether the kernel's route for everything leaves by the tunnel's device while the tunnel is on.</summary>
    TunnelHoldsDefault = 1,

    /// <summary>Whether a route more specific than the tunnel's leaves by another interface.</summary>
    AroundTunnel = 2,

    /// <summary>Whether the lease of the primary link carries classless static routes.</summary>
    PushedByNetwork = 3,

    /// <summary>Whether the range the primary link is directly on is one a network may call its own.</summary>
    OwnRange = 4,

    /// <summary>Whether the gateway's hardware address is the one this network was first seen with.</summary>
    Gateway = 5,
}
