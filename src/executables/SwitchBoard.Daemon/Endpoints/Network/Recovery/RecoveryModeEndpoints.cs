using FastEndpoints;
using FluentValidation;
using Microsoft.AspNetCore.Http.HttpResults;
using SwitchBoard.Daemon.Http;
using SwitchBoard.Daemon.Security;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Platform.Abstractions.Messaging;
using SwitchBoard.Platform.Contracts.Access;
using Wolverine;

namespace SwitchBoard.Daemon.Endpoints.Network.Recovery;

/// <summary>The recovery mode as it is stored: how far the monitor goes when it finds a fault.</summary>
public sealed class GetRecoveryModeEndpoint(IMessageBus bus)
    : EndpointWithoutRequest<Results<Ok<RecoveryModeDto>, ProblemHttpResult>>
{
    public override void Configure()
    {
        Get("/v1/network/recovery/mode");
        Permissions(PermissionClaims.For(AccessPermissions.Observe));
    }

    public override Task<Results<Ok<RecoveryModeDto>, ProblemHttpResult>> ExecuteAsync(CancellationToken ct) =>
        bus.RequestAsync(new GetRecoveryMode(), ct).ToHttpResult();
}

public sealed class SetRecoveryModeRequest
{
    /// <summary>The mode to set, by its name: Off or Watch. Taken from the body and from nowhere else.</summary>
    [DontBind(BodyOnly.Not)]
    public string? Mode { get; set; }

    // SECURITY INVARIANT: a mode is set by its name, exactly as it is written, and by nothing else. A number,
    // a name in another case, and several names with commas between them are all things the language would
    // read as a mode, and none of them is one here.
    internal static RecoveryMode? Named(string? name) =>
        Enum.GetNames<RecoveryMode>().Contains(name, StringComparer.Ordinal) ? Enum.Parse<RecoveryMode>(name!) : null;
}

public sealed class SetRecoveryModeRequestValidator : Validator<SetRecoveryModeRequest>
{
    public SetRecoveryModeRequestValidator()
    {
        RuleFor(request => request.Mode)
            .Must(name => SetRecoveryModeRequest.Named(name) is not null)
            .WithMessage($"The mode must be one of: {string.Join(", ", Enum.GetNames<RecoveryMode>())}.");
    }
}

/// <summary>
/// Sets the recovery mode. Under any mode but Off the daemon sends requests of its own, to the engine and to
/// the pages the probes ask for, so switching it takes the highest permission.
/// </summary>
public sealed class SetRecoveryModeEndpoint(IMessageBus bus)
    : Endpoint<SetRecoveryModeRequest, Results<Ok<RecoveryModeDto>, ProblemHttpResult>>
{
    public override void Configure()
    {
        Put("/v1/network/recovery/mode");
        Permissions(PermissionClaims.For(AccessPermissions.Administer));
    }

    // The validator has refused whatever is not a mode's name before this runs.
    public override Task<Results<Ok<RecoveryModeDto>, ProblemHttpResult>> ExecuteAsync(SetRecoveryModeRequest req, CancellationToken ct) =>
        bus.RequestAsync(new SetRecoveryMode(SetRecoveryModeRequest.Named(req.Mode)!.Value, User.ToActor()), ct).ToHttpResult();
}
