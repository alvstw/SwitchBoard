using SwitchBoard.Platform.Domain.Audit;
using SwitchBoard.Platform.Internal.Audit;

namespace SwitchBoard.Platform.Application.Audit;

public static class RecordControlActionHandler
{
    public static Task Handle(
        RecordControlAction command,
        IControlAuditRepository audit,
        TimeProvider timeProvider,
        CancellationToken cancellation)
    {
        var now = timeProvider.GetUtcNow();
        var action = new ControlAction(command.Kind, command.Target, command.RequestedValue)
            .WithPreviousValue(command.PreviousValue);

        var entry = ControlAuditEntry.Record(
            ControlAuditEntryId.New(now),
            now,
            command.Actor.ToDomain(),
            action,
            command.Outcome,
            command.Reason,
            command.RequestId,
            command.OperationId);

        return audit.AppendAsync(entry, cancellation);
    }
}
