using FastEndpoints;
using Microsoft.AspNetCore.Http.HttpResults;
using SwitchBoard.Daemon.Http;
using SwitchBoard.Daemon.Security;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Platform.Abstractions.Messaging;
using SwitchBoard.Platform.Contracts.Access;
using Wolverine;

namespace SwitchBoard.Daemon.Endpoints.Network.Engine;

public sealed class GetEngineLifecycleEndpoint(IMessageBus bus)
    : EndpointWithoutRequest<Results<Ok<EngineLifecycleDto>, ProblemHttpResult>>
{
    public override void Configure()
    {
        Get("/v1/network/engine/lifecycle");
        Permissions(PermissionClaims.For(AccessPermissions.Observe));
    }

    public override Task<Results<Ok<EngineLifecycleDto>, ProblemHttpResult>> ExecuteAsync(CancellationToken ct) =>
        bus.RequestAsync(new GetEngineLifecycle(), ct).ToHttpResult();
}
