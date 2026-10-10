using SwitchBoard.Application.Audit;
using SwitchBoard.Application.Contracts.Messaging;

namespace SwitchBoard.Application.Tests.Fakes;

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
            await RecordControlActionHandler.Handle(trace.ToRecordCommand(), audit, timeProvider, CancellationToken.None);
        }
    }
}
