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

public sealed class GetEngineUiEndpoint(IMessageBus bus)
    : EndpointWithoutRequest<Results<Ok<EngineUiDto>, ProblemHttpResult>>
{
    public override void Configure()
    {
        Get("/v1/network/engine/ui");
        Permissions(PermissionClaims.For(AccessPermissions.Observe));
    }

    public override Task<Results<Ok<EngineUiDto>, ProblemHttpResult>> ExecuteAsync(CancellationToken ct) =>
        bus.RequestAsync(new GetEngineUi(), ct).ToHttpResult();
}

public sealed class OpenEngineUiRequest
{
    /// <summary>How long the engine UI stays open. Omit it for the default. Taken from the body and from nowhere else.</summary>
    [DontBind(BodyOnly.Not)]
    public int? LifetimeMinutes { get; set; }
}

public sealed class OpenEngineUiRequestValidator : Validator<OpenEngineUiRequest>
{
    public OpenEngineUiRequestValidator()
    {
        RuleFor(request => request.LifetimeMinutes)
            .InclusiveBetween(1, EngineUiConsts.MaxLifetimeMinutes)
            .When(request => request.LifetimeMinutes is not null);
    }
}

/// <summary>
/// Opens the gateway to the engine's web UI. Whoever holds the secret it returns can steer the engine
/// through the engine UI until the gateway closes, so this takes the highest permission.
/// </summary>
public sealed class OpenEngineUiEndpoint(IMessageBus bus)
    : Endpoint<OpenEngineUiRequest, Results<Ok<EngineUiGrantDto>, ProblemHttpResult>>
{
    public override void Configure()
    {
        Post("/v1/network/engine/ui/open");
        Permissions(PermissionClaims.For(AccessPermissions.Administer));
    }

    public override Task<Results<Ok<EngineUiGrantDto>, ProblemHttpResult>> ExecuteAsync(
        OpenEngineUiRequest req,
        CancellationToken ct)
    {
        // The response carries a secret; nothing along the way may keep a copy.
        HttpContext.Response.Headers.CacheControl = "no-store";
        return bus.RequestAsync(new OpenEngineUi(req.LifetimeMinutes, User.ToActor()), ct).ToHttpResult();
    }
}

public sealed class CloseEngineUiEndpoint(IMessageBus bus)
    : EndpointWithoutRequest<Results<Ok<EngineUiDto>, ProblemHttpResult>>
{
    public override void Configure()
    {
        Post("/v1/network/engine/ui/close");
        Permissions(PermissionClaims.For(AccessPermissions.Administer));
    }

    public override Task<Results<Ok<EngineUiDto>, ProblemHttpResult>> ExecuteAsync(CancellationToken ct) =>
        bus.RequestAsync(new CloseEngineUi(User.ToActor()), ct).ToHttpResult();
}
