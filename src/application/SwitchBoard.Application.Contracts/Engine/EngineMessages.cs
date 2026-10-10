using SwitchBoard.Application.Contracts.Audit;
using SwitchBoard.Application.Contracts.Messaging;
using SwitchBoard.Domain.Shared.Audit;

namespace SwitchBoard.Application.Contracts.Engine;

/// <summary>Asks the engine what it reports about itself, and how its controller is exposed.</summary>
public sealed record GetEngineStatus : IQuery<EngineStatusDto>;

/// <summary>Asks whether the gateway to the engine's web UI is open.</summary>
public sealed record GetEngineUi : IQuery<EngineUiDto>;

/// <summary>
/// Opens the gateway to the engine's web UI for a limited time and answers with the secret that admits a
/// browser to it. Opening again replaces the earlier secret.
/// </summary>
/// <param name="LifetimeMinutes">How long it stays open; <c>null</c> uses the default.</param>
public sealed record OpenEngineUi(int? LifetimeMinutes, ActorDto Actor)
    : ICommand<EngineUiGrantDto>, IControlCommand
{
    private const string Target = "engine UI";

    ControlActionKind IControlCommand.ActionKind => ControlActionKind.OpenEngineUi;

    string IControlCommand.AuditTarget => Target;

    string? IControlCommand.AuditRequestedValue => LifetimeMinutes is { } minutes ? $"{minutes} minutes" : "default lifetime";
}

/// <summary>Closes the gateway to the engine's web UI at once.</summary>
public sealed record CloseEngineUi(ActorDto Actor) : ICommand<EngineUiDto>, IControlCommand
{
    private const string Target = "engine UI";

    ControlActionKind IControlCommand.ActionKind => ControlActionKind.CloseEngineUi;

    string IControlCommand.AuditTarget => Target;

    string? IControlCommand.AuditRequestedValue => null;
}
