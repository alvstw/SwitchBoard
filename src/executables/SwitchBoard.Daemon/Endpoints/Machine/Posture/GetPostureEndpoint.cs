using FastEndpoints;
using Microsoft.AspNetCore.Http.HttpResults;
using SwitchBoard.Daemon.Http;
using SwitchBoard.Daemon.Security;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Platform.Abstractions.Messaging;
using SwitchBoard.Platform.Contracts.Access;
using Wolverine;

namespace SwitchBoard.Daemon.Endpoints.Machine.Posture;

/// <summary>This Mac's posture: every protection with its latest reading, where it was read from, and when.</summary>
public sealed class GetPostureEndpoint(IMessageBus bus)
    : EndpointWithoutRequest<Results<Ok<PostureDto>, ProblemHttpResult>>
{
    public override void Configure()
    {
        Get("/v1/machine/posture");
        Permissions(PermissionClaims.For(AccessPermissions.Observe));
    }

    // SECURITY INVARIANT: who administers this Mac is named only to a caller that holds Administer. A caller
    // that may observe is told how many administrators there are, and no more. The route is one for both, so
    // that a status page can show posture; what differs is decided here, from the token's own permissions, and
    // nothing in the request can ask for the names.
    public override Task<Results<Ok<PostureDto>, ProblemHttpResult>> ExecuteAsync(CancellationToken ct) =>
        bus.RequestAsync(new GetPosture(WithMemberNames: User.HasClaim(PermissionClaims.Type, PermissionClaims.For(AccessPermissions.Administer))), ct).ToHttpResult();
}
