using SwitchBoard.Network.Contracts.Connectivity;

namespace SwitchBoard.Network.Domain.Connectivity;

/// <summary>One change between two readings of this Mac's routes.</summary>
/// <param name="At">When the reading that showed it was taken.</param>
/// <param name="Check">The check it is about.</param>
/// <param name="Route">The route it is about, when it is about one.</param>
/// <param name="Gateway">The gateway it is about, when it is about one.</param>
public sealed record RouteChange(DateTimeOffset At, RouteChangeKind Kind, RouteCheck Check, FoundRoute? Route, GatewayChange? Gateway);

/// <summary>
/// What changed between one survey and the next: a pure function of the two and of what is remembered, so that
/// the same readings always give the same changes.
/// </summary>
public static class RouteChanges
{
    /// <summary>
    /// How every check ended when it could last tell. A check that cannot tell now leaves what it last told in
    /// place: that a finding could not be looked at again is not that it went, and a reading that failed must
    /// not be remembered as the moment everything was put right.
    /// </summary>
    /// <param name="lastTold">What this answered for the survey before, or null when this is the first.</param>
    public static RouteSurvey LastTold(RouteSurvey? lastTold, RouteSurvey now)
    {
        ArgumentNullException.ThrowIfNull(now);

        return lastTold is null
            ? now
            : now with { Outcomes = [.. now.Outcomes.Select(outcome => outcome is RouteCheckNotTold ? lastTold.Of(outcome.Check) : outcome)] };
    }

    /// <summary>
    /// The changes the latest survey shows against the one before it, each as <see cref="LastTold"/> answers it. A finding is compared by what it is
    /// about, route by route, so that a second route joining a finding that already stood is a change. Before
    /// the first survey nothing was found, so whatever the first one finds has appeared.
    /// </summary>
    /// <param name="before">The survey before this one, or null when this is the first.</param>
    /// <param name="remembered">The networks as they were remembered before this survey was made.</param>
    /// <param name="at">When the reading the latest survey is of was taken.</param>
    public static IReadOnlyList<RouteChange> Between(RouteSurvey? before, RouteSurvey now, KnownNetworks remembered, DateTimeOffset at)
    {
        ArgumentNullException.ThrowIfNull(now);
        ArgumentNullException.ThrowIfNull(remembered);

        var changes = new List<RouteChange>();
        foreach (var check in RouteRules.Checks)
        {
            var was = SubjectsOf(before?.Of(check));
            var isNow = SubjectsOf(now.Of(check));
            changes.AddRange(isNow.Where(subject => !was.Any(other => other.Is(subject)))
                .Select(subject => new RouteChange(at, RouteChangeKind.FindingAppeared, check, subject.Route, subject.Gateway)));
            changes.AddRange(was.Where(subject => !isNow.Any(other => other.Is(subject)))
                .Select(subject => new RouteChange(at, RouteChangeKind.FindingWent, check, subject.Route, subject.Gateway)));
        }

        // A gateway that changed: the network is one that was seen before, and its gateway answers at another
        // hardware address than it last did. Against the address it was first seen with, the check decides.
        if (now.Gateway is { HardwareAddress: { } hardware, Network: { } network } gateway
            && remembered.Find(network) is { } known
            && known.Latest != hardware)
        {
            changes.Add(new RouteChange(at, RouteChangeKind.GatewayChanged, RouteCheck.Gateway, null, new GatewayChange(gateway.Address, hardware, known.Latest)));
        }

        return changes;
    }

    // What a finding is about: each route it names, or its gateway, or, when it names neither, itself.
    private static List<Subject> SubjectsOf(RouteCheckOutcome? outcome)
    {
        if (outcome is not RouteFinding finding)
        {
            return [];
        }

        if (finding.Routes.Count == 0)
        {
            return [new Subject(finding.Check, null, finding.Gateway)];
        }

        return [.. finding.Routes.Distinct().Select(route => new Subject(finding.Check, route, null))];
    }

    private sealed record Subject(RouteCheck Check, FoundRoute? Route, GatewayChange? Gateway)
    {
        // A route a lease carries is the same route whether or not it is in the table: the interface it is
        // named with there is not part of what the lease said, and does not make it another.
        public bool Is(Subject other) => Check == RouteCheck.PushedByNetwork
            ? Route?.Destination == other.Route?.Destination && Route?.Gateway == other.Route?.Gateway && Gateway == other.Gateway
            : Route == other.Route && Gateway == other.Gateway;
    }
}
