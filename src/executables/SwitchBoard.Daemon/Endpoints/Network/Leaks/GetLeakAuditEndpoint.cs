using FastEndpoints;
using Microsoft.AspNetCore.Http.HttpResults;
using SwitchBoard.Daemon.Http;
using SwitchBoard.Daemon.Security;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Platform.Abstractions.Messaging;
using SwitchBoard.Platform.Contracts.Access;
using Wolverine;

namespace SwitchBoard.Daemon.Endpoints.Network.Leaks;

/// <summary>
/// The leak audit: where the engine, as it is running now, lets traffic leave another way than the rules say, or
/// lets something reach this Mac. It is made when it is asked for, from one reading of the engine, and it
/// changes nothing. Whoever asks while one is being made, or within three seconds of it, is answered from that
/// one. An engine that does not answer is said as that, and never as an audit with nothing in it.
/// </summary>
public sealed class GetLeakAuditEndpoint(IMessageBus bus)
    : EndpointWithoutRequest<Results<Ok<LeakAuditDto>, ProblemHttpResult>>
{
    public override void Configure()
    {
        Get("/v1/network/leaks");
        Permissions(PermissionClaims.For(AccessPermissions.Observe));
    }

    // SECURITY INVARIANT: the engine's own detail, what a rule matches and the addresses in the engine's
    // settings, is shown only to a caller that holds Administer. A caller that may observe is shown a rule by
    // its kind and the proxy it names, and an address by what it is. The route is one for both, so that a
    // status page can show the audit; what differs is decided here, from the token's own permissions, and
    // nothing in the request can ask for the detail.
    public override Task<Results<Ok<LeakAuditDto>, ProblemHttpResult>> ExecuteAsync(CancellationToken ct) =>
        bus.RequestAsync(new GetLeakAudit(WithEngineDetail: User.HasClaim(PermissionClaims.Type, PermissionClaims.For(AccessPermissions.Administer))), ct).ToHttpResult();
}
