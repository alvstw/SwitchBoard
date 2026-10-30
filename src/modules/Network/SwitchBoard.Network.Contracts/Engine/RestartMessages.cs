using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Contracts.Messaging;

namespace SwitchBoard.Network.Contracts.Engine;

/// <summary>Reserves broker-issued identities for an exact intent without submitting an engine effect.</summary>
public sealed record ReserveEngineRestart(RestartIntentDto Intent, ActorDto Actor)
    : ICommand<RestartReservationDto>, IOperationControlCommand
{
    ControlActionKind IControlCommand.ActionKind => ControlActionKind.ReserveEngineRestart;

    string IControlCommand.AuditTarget => "engine";

    string? IControlCommand.AuditRequestedValue => "reserve restart";
}

/// <summary>Submits or reads the same reserved operation. Caller cancellation only stops waiting.</summary>
public sealed record RestartEngine(Guid RequestId, Guid OperationId, RestartIntentDto Intent, ActorDto Actor)
    : ICommand<RestartOperationDto>, IOperationControlCommand
{
    ControlActionKind IControlCommand.ActionKind => ControlActionKind.RestartEngine;

    string IControlCommand.AuditTarget => "engine";

    string? IControlCommand.AuditRequestedValue => "restart";
}
