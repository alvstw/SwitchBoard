using CSharpFunctionalExtensions;
using FastEndpoints;
using Microsoft.AspNetCore.Http.HttpResults;
using SwitchBoard.Application.Contracts.Routing;
using SwitchBoard.Application.Messaging;
using SwitchBoard.Daemon.Http;
using SwitchBoard.Daemon.Security;
using SwitchBoard.Domain.Shared.Access;
using Wolverine;

namespace SwitchBoard.Daemon.Endpoints.Routing;

public sealed record ListProxyGroupsResponse(IReadOnlyList<ProxyGroupDto> Groups);

public sealed class ListProxyGroupsEndpoint(IMessageBus bus)
    : EndpointWithoutRequest<Results<Ok<ListProxyGroupsResponse>, ProblemHttpResult>>
{
    public override void Configure()
    {
        Get("/v1/routing/proxy-groups");
        Permissions(PermissionClaims.For(AccessPermissions.Observe));
    }

    public override Task<Results<Ok<ListProxyGroupsResponse>, ProblemHttpResult>> ExecuteAsync(CancellationToken ct) =>
        bus.RequestAsync(new ListProxyGroups(), ct)
            .Map(groups => new ListProxyGroupsResponse(groups))
            .ToHttpResult();
}
