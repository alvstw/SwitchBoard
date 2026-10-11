using SwitchBoard.Network.Domain.Connectivity;

namespace SwitchBoard.Network.Internal.Connectivity;

/// <summary>What is kept of this Mac's routes, for whoever asks. It is answered from memory: asking reads nothing.</summary>
public interface IRouteRecord
{
    /// <summary>What was last read and what is remembered. Before the first reading it says that nothing was read.</summary>
    RouteState Latest { get; }
}

/// <summary>What is kept at one moment: the latest survey, and what is remembered beside it. Nothing of it is stored.</summary>
/// <param name="AsOf">When the reading the survey is of was taken. Null before the first.</param>
/// <param name="Verified">Whether that reading was taken on a version of macOS its source was verified on. Null before the first.</param>
/// <param name="VerifiedOn">The versions of macOS the source was verified on, in words.</param>
/// <param name="Survey">How every check ended, and the gateway as it was seen.</param>
/// <param name="Network">What is remembered of the network that gateway is on, when it has been seen with a hardware address.</param>
/// <param name="Changes">The changes that are remembered, newest first.</param>
public sealed record RouteState(
    DateTimeOffset? AsOf,
    bool? Verified,
    string VerifiedOn,
    RouteSurvey Survey,
    KnownNetwork? Network,
    IReadOnlyList<RouteChange> Changes);
