using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;

namespace SwitchBoard.Network.Application.Connectivity;

/// <summary>
/// Answers what this Mac's routes showed when they were last read. It reads nothing for the question: the
/// answer is what is kept, and before the first reading it says that nothing was read.
/// </summary>
public static class GetRoutesHandler
{
    public static Result<RoutesDto, Error> Handle(GetRoutes query, IRouteRecord record) => record.Latest.ToDto();
}

internal static class RouteMappings
{
    public static RoutesDto ToDto(this RouteState state) => new(
        state.AsOf,
        state.Verified,
        state.VerifiedOn,
        [.. state.Survey.Findings.Select(finding => new RouteFindingDto(
            finding.Check,
            finding.Severity,
            finding.Seen,
            finding.Means,
            [.. finding.Routes.Select(ToDto)],
            finding.RoutesNotListed,
            finding.Gateway?.ToDto()))],
        [.. state.Survey.InOrder.Select(inOrder => new RouteCheckInOrderDto(inOrder.Check, inOrder.Seen))],
        [.. state.Survey.CannotBeTold.Select(notTold => new RouteCheckNotToldDto(notTold.Check, notTold.Reason, notTold.Because))],
        state.Survey.Gateway is { } gateway
            ? new GatewayDto(
                gateway.Address.ToString(),
                gateway.Interface.Value,
                gateway.Range?.ToString(),
                gateway.HardwareAddress?.ToString(),
                state.Network?.First.ToString(),
                state.Network?.FirstSeenAt,
                gateway.Source)
            : null,
        [.. state.Changes.Select(change => new RouteChangeDto(change.At, change.Kind, change.Check, change.Route?.ToDto(), change.Gateway?.ToDto()))]);

    private static RouteDto ToDto(this FoundRoute route) =>
        new(route.Destination.Network.ToString(), route.Destination.PrefixLength, route.Interface?.Value, route.Gateway?.ToString());

    private static GatewayChangeDto ToDto(this GatewayChange change) =>
        new(change.Address.ToString(), change.Now.ToString(), change.Before.ToString());
}
