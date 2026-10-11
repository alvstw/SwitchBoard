using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;
using SwitchBoard.Platform.Abstractions.Audit;
using Wolverine;

namespace SwitchBoard.Network.Application.Connectivity;

public static class GetRecoveryModeHandler
{
    public static async Task<Result<RecoveryModeDto, Error>> Handle(
        GetRecoveryMode query,
        IRecoveryPolicyRepository policies,
        CancellationToken cancellation) =>
        (await policies.GetAsync(cancellation)).ToDto();
}

public static class SetRecoveryModeHandler
{
    public static async Task<(Result<RecoveryModeDto, Error>, OutgoingMessages)> Handle(
        SetRecoveryMode command,
        ControlActionTrace trace,
        IRecoveryPolicyRepository policies,
        TimeProvider timeProvider,
        CancellationToken cancellation)
    {
        var now = timeProvider.GetUtcNow();
        var events = new OutgoingMessages();

        // Read, decided, and written as one step that nothing comes between. The command and the daemon both
        // set the mode, and what this records as the mode before is then the mode that was there, and what it
        // announces is a change that happened.
        //
        // SECURITY INVARIANT: after a mode was set, the store says that mode. A stored number that is no mode
        // today could be one in a later version, so it is replaced even when the mode acted on was already
        // the one asked for.
        var set = await policies.ChangeAsync(
            policy =>
            {
                trace.ObservePreviousValue(policy.Effective.ToString());
                return policy.Set(command.Mode, now).Map(change => (Change: change, Stored: policy.ToDto()));
            },
            cancellation);

        // Announced only once it is stored, and only when the mode acted on is another one.
        if (set.TryGetValue(out var done) && !done.Change.IsNoOp)
        {
            events.Add(done.Change.ToEvent(now));
        }

        return (trace.Complete(set.Map(stored => stored.Stored)), events);
    }
}

/// <summary>
/// The mode was changed in this program, so the monitor is told now. A change made by another program has no
/// event here, and the monitor finds it by looking.
/// </summary>
public static class RecoveryModeChangedHandler
{
    public static void Handle(RecoveryModeChanged changed, IRecoveryModeSignal signal) => signal.Changed();
}
