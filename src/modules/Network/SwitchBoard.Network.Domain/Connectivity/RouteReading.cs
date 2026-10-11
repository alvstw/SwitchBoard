using SwitchBoard.Network.Contracts.Connectivity;

namespace SwitchBoard.Network.Domain.Connectivity;

/// <summary>
/// One reading of what this Mac says of its own routes: the route table with the neighbours' entries in it,
/// the lease of the primary link, and the router the system's configuration resolved for the primary service.
/// Each part was read or was not, by itself, and says which.
/// </summary>
public sealed record RouteReading(Observed<RouteTable> Table, Observed<Lease> Lease, Observed<RouterSaid> Router)
{
    /// <summary>Nothing was read, for one reason: the source was not asked, did not answer, or failed.</summary>
    public static RouteReading NotRead(RouteNotToldReason why, string because) =>
        new(Observed<RouteTable>.Not(why, because), Observed<Lease>.Not(why, because), Observed<RouterSaid>.Not(why, because));
}
