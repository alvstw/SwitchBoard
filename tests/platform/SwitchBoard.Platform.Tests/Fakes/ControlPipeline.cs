using SwitchBoard.Platform.Abstractions.Audit;
using SwitchBoard.Platform.Application.Audit;
using SwitchBoard.Platform.Contracts.Messaging;

namespace SwitchBoard.Platform.Tests.Fakes;

/// <summary>
/// Runs a control handler the way the bus does: the audit middleware before it, and the audit record written
/// in a finally block after it. The real weaving is generated code; integration tests cover that.
/// </summary>
internal sealed class ControlPipeline(InMemoryControlAuditRepository audit, TimeProvider timeProvider)
{
    public async Task<TResult> RunAsync<TResult>(IControlCommand command, Func<ControlActionTrace, Task<TResult>> handler)
    {
        var trace = ControlAuditMiddleware.Before(command);
        try
        {
            return await handler(trace);
        }
        finally
        {
            await RecordControlActionHandler.Handle(ControlAuditMiddleware.ToRecordCommand(trace), audit, timeProvider, CancellationToken.None);
        }
    }
}
