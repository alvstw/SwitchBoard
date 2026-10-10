using FastEndpoints;
using Microsoft.AspNetCore.Http.HttpResults;
using SwitchBoard.Application.Contracts.Engine;
using SwitchBoard.Application.Messaging;
using SwitchBoard.Daemon.Http;
using SwitchBoard.Daemon.Security;
using SwitchBoard.Domain.Shared.Access;
using Wolverine;

namespace SwitchBoard.Daemon.Endpoints.Engine;

public sealed class GetEngineStatusEndpoint(IMessageBus bus)
    : EndpointWithoutRequest<Results<Ok<EngineStatusDto>, ProblemHttpResult>>
{
    public override void Configure()
    {
        Get("/v1/engine");
        Permissions(PermissionClaims.For(AccessPermissions.Observe));
    }

    public override Task<Results<Ok<EngineStatusDto>, ProblemHttpResult>> ExecuteAsync(CancellationToken ct) =>
        bus.RequestAsync(new GetEngineStatus(), ct).ToHttpResult();
}
