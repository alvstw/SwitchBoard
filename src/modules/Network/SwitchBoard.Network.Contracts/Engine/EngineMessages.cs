using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Contracts.Messaging;

namespace SwitchBoard.Network.Contracts.Engine;

/// <summary>Asks the engine what it reports about itself, and how its controller is exposed.</summary>
public sealed record GetEngineStatus : IQuery<EngineStatusDto>;

/// <summary>
/// Asks for the leak audit: where the engine, as it is running now, lets traffic leave another way than the
/// rules say, or lets something reach this Mac. It reads, and changes nothing.
/// </summary>
/// <param name="WithEngineDetail">
/// Whether the answer may show the engine's own detail beside a check: what a rule matches, and the addresses
/// and prefixes in the engine's settings. Whoever sends the message says so for whoever asked it, and it is no
/// unless it is said. Without it a rule is shown by its kind and the proxy it names, and an address by what it
/// is. A key, a password, and a user name are shown either way to nobody.
/// </param>
public sealed record GetLeakAudit(bool WithEngineDetail = false) : IQuery<LeakAuditDto>;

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
