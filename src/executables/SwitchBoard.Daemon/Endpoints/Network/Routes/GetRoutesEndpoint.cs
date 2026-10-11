using FastEndpoints;
using Microsoft.AspNetCore.Http.HttpResults;
using SwitchBoard.Daemon.Http;
using SwitchBoard.Daemon.Security;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Platform.Abstractions.Messaging;
using SwitchBoard.Platform.Contracts.Access;
using Wolverine;

namespace SwitchBoard.Daemon.Endpoints.Network.Routes;

/// <summary>
/// What this Mac's own route table, its gateway's neighbour entry, and the lease of its primary link showed
/// when the daemon last read them: whether anything sends traffic around the tunnel, and whether the gateway is
/// still the machine it was. It is answered from memory: asking reads nothing and changes nothing. Before the
/// first reading every check says that nothing was read, which is never an answer with nothing found.
/// </summary>
public sealed class GetRoutesEndpoint(IMessageBus bus)
    : EndpointWithoutRequest<Results<Ok<RoutesDto>, ProblemHttpResult>>
{
    public override void Configure()
    {
        Get("/v1/network/routes");
        Permissions(PermissionClaims.For(AccessPermissions.Observe));
    }

    public override Task<Results<Ok<RoutesDto>, ProblemHttpResult>> ExecuteAsync(CancellationToken ct) =>
        bus.RequestAsync(new GetRoutes(), ct).ToHttpResult();
}
