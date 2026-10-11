using FastEndpoints;
using Microsoft.AspNetCore.Http.HttpResults;
using SwitchBoard.Daemon.Http;
using SwitchBoard.Daemon.Security;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Platform.Abstractions.Messaging;
using SwitchBoard.Platform.Contracts.Access;
using Wolverine;

namespace SwitchBoard.Daemon.Endpoints.Network;

/// <summary>What the monitor knows now: the diagnosis, the signals behind it, and what it would call for.</summary>
public sealed class GetNetworkWatchEndpoint(IMessageBus bus)
    : EndpointWithoutRequest<Results<Ok<NetworkWatchDto>, ProblemHttpResult>>
{
    public override void Configure()
    {
        Get("/v1/network");
        Permissions(PermissionClaims.For(AccessPermissions.Observe));
    }

    public override Task<Results<Ok<NetworkWatchDto>, ProblemHttpResult>> ExecuteAsync(CancellationToken ct) =>
        bus.RequestAsync(new GetNetworkWatch(), ct).ToHttpResult();
}
