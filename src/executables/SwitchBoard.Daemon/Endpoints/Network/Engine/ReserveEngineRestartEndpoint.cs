using System.Text.Json.Serialization;
using FastEndpoints;
using FluentValidation;
using Microsoft.AspNetCore.Http.HttpResults;
using SwitchBoard.Daemon.Http;
using SwitchBoard.Daemon.Security;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Platform.Abstractions.Messaging;
using SwitchBoard.Platform.Contracts.Access;
using Wolverine;

namespace SwitchBoard.Daemon.Endpoints.Network.Engine;

/// <summary>Closed body shape; state is read by exact name, never a numeric/default enum.</summary>
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed class RestartIntentRequest
{
    public string? ExpectedState { get; set; }

    public long ExpectedGeneration { get; set; }

    public long ExpectedFencingEpoch { get; set; }

    internal RestartIntentDto ToDto() => new(ExpectedState switch
    {
        "Running" => VerifiedNetworkState.Running,
        "Sealed" => VerifiedNetworkState.Sealed,
        _ => (VerifiedNetworkState)(-1),
    }, ExpectedGeneration, ExpectedFencingEpoch);
}

internal sealed class RestartIntentRequestValidator : AbstractValidator<RestartIntentRequest>
{
    public RestartIntentRequestValidator()
    {
        RuleFor(request => request.ExpectedState).Must(state => state is "Running" or "Sealed")
            .WithMessage("Restart requires Running or Sealed; Stopped requires Start.");
        RuleFor(request => request.ExpectedGeneration).GreaterThan(0);
        RuleFor(request => request.ExpectedFencingEpoch).GreaterThan(0);
    }
}

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed class ReserveEngineRestartRequest
{
    [DontBind(BodyOnly.Not)]
    public RestartIntentRequest? Intent { get; set; }
}

public sealed class ReserveEngineRestartRequestValidator : Validator<ReserveEngineRestartRequest>
{
    public ReserveEngineRestartRequestValidator()
    {
        RuleFor(request => request.Intent!).NotNull().SetValidator(new RestartIntentRequestValidator());
    }
}

public sealed class ReserveEngineRestartEndpoint(IMessageBus bus)
    : Endpoint<ReserveEngineRestartRequest, Results<Ok<RestartReservationDto>, ProblemHttpResult>>
{
    public override void Configure()
    {
        Post("/v1/network/engine/restart-reservations");
        // SECURITY INVARIANT: identities confer no permission. Every reservation needs Administer and
        // the actor comes only from the authenticated principal; unknown body properties are refused.
        Permissions(PermissionClaims.For(AccessPermissions.Administer));
    }

    public override Task<Results<Ok<RestartReservationDto>, ProblemHttpResult>> ExecuteAsync(ReserveEngineRestartRequest req, CancellationToken ct) =>
        bus.RequestAsync(new ReserveEngineRestart(req.Intent!.ToDto(), User.ToActor()), ct).ToHttpResult();
}
