namespace SwitchBoard.Network.Contracts.Connectivity;

/// <summary>What changed between two readings of this Mac's routes.</summary>
public enum RouteChangeKind
{
    /// <summary>A check found something it had not found in the reading before.</summary>
    FindingAppeared = 1,

    /// <summary>Something a check had found is no longer found.</summary>
    FindingWent = 2,

    /// <summary>The gateway of a network seen before has another hardware address than it last had.</summary>
    GatewayChanged = 3,
}
