using CSharpFunctionalExtensions;
using FastEndpoints;
using Microsoft.AspNetCore.Http.HttpResults;
using SwitchBoard.Daemon.Http;
using SwitchBoard.Daemon.Security;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Platform.Abstractions.Messaging;
using SwitchBoard.Platform.Contracts.Access;
using Wolverine;

namespace SwitchBoard.Daemon.Endpoints.Network.Routing;

public sealed record ListProxyGroupsResponse(IReadOnlyList<ProxyGroupDto> Groups);

public sealed class ListProxyGroupsEndpoint(IMessageBus bus)
    : EndpointWithoutRequest<Results<Ok<ListProxyGroupsResponse>, ProblemHttpResult>>
{
    public override void Configure()
    {
        Get("/v1/network/routing/proxy-groups");
        Permissions(PermissionClaims.For(AccessPermissions.Observe));
    }

    public override Task<Results<Ok<ListProxyGroupsResponse>, ProblemHttpResult>> ExecuteAsync(CancellationToken ct) =>
        bus.RequestAsync(new ListProxyGroups(), ct)
            .Map(groups => new ListProxyGroupsResponse(groups))
            .ToHttpResult();
}
