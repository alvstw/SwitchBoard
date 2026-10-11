using FastEndpoints;
using Microsoft.AspNetCore.Http.HttpResults;
using SwitchBoard.Daemon.Http;
using SwitchBoard.Daemon.Security;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Platform.Abstractions.Messaging;
using SwitchBoard.Platform.Contracts.Access;
using Wolverine;

namespace SwitchBoard.Daemon.Endpoints.Network.Engine;

public sealed class GetEngineStatusEndpoint(IMessageBus bus)
    : EndpointWithoutRequest<Results<Ok<EngineStatusDto>, ProblemHttpResult>>
{
    public override void Configure()
    {
        Get("/v1/network/engine");
        Permissions(PermissionClaims.For(AccessPermissions.Observe));
    }

    public override Task<Results<Ok<EngineStatusDto>, ProblemHttpResult>> ExecuteAsync(CancellationToken ct) =>
        bus.RequestAsync(new GetEngineStatus(), ct).ToHttpResult();
}
