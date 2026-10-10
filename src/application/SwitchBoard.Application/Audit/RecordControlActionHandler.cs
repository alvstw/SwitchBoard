using SwitchBoard.Domain.Audit;

namespace SwitchBoard.Application.Audit;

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
            command.Reason);

        return audit.AppendAsync(entry, cancellation);
    }
}
