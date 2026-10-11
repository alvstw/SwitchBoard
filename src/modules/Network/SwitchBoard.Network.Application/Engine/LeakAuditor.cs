using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Internal.Engine;

namespace SwitchBoard.Network.Application.Engine;

/// <summary>Makes one leak audit, from one reading of the engine and one of this Mac. Whoever wires the auditor says how.</summary>
internal delegate Task<Result<LeakAudit, Error>> LeakAuditMaker(CancellationToken cancellation);

/// <summary>
/// Makes the leak audit for whoever asks, and bounds what asking costs the engine. One audit is under way at a
/// time: whoever asks while one is, waits for that one and is handed it. An audit that was just made is handed
/// again to whoever asks within <see cref="HandedAgainFor"/>, and then it is dropped.
/// </summary>
/// <remarks>
/// An audit is four reads of an engine that runs as root, and the largest of them can be megabytes. Without
/// this, as many callers as the listener takes would each have the engine read at once, and one caller could
/// have it read without pause. With it the engine is read by one audit at a time, and no more often than an
/// audit takes and <see cref="HandedAgainFor"/> after it, however many ask. Nothing is asked on a timer: the
/// one timer here forgets, and asks nothing.
/// </remarks>
internal sealed class LeakAuditor(LeakAuditMaker make, TimeProvider time) : ILeakAuditor, IDisposable
{
    /// <summary>
    /// How long an audit that is finished is handed again to whoever asks. It is short on purpose: an audit says
    /// what the engine is doing now, and one that is seconds old still does, while a page that asks again as it
    /// is drawn, or several that are open at once, cost one reading. After it nothing of the audit is kept.
    /// </summary>
    internal static readonly TimeSpan HandedAgainFor = TimeSpan.FromSeconds(3);

    private readonly Lock _gate = new();

    // The audit under way, or the one that was last made and is still handed again. Null when there is neither.
    private Task<Result<LeakAudit, Error>>? _audit;

    // What drops the audit when its time is over. It is set when an audit is finished, and at no other time.
    private ITimer? _forgetting;

    /// <summary>Whether an audit is under way, or one that is finished is still kept.</summary>
    internal bool KeepsAnAudit
    {
        get
        {
            lock (_gate)
            {
                return _audit is not null;
            }
        }
    }

    public Task<Result<LeakAudit, Error>> AuditAsync(CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return Task.FromCanceled<Result<LeakAudit, Error>>(cancellationToken);
        }

        Task<Result<LeakAudit, Error>> audit;
        lock (_gate)
        {
            // SECURITY INVARIANT: one audit is under way at a time, and one that is kept is handed again and
            // not made again. Whatever is kept here is younger than HandedAgainFor: KeepFor takes it away.
            audit = _audit ??= Task.Run(MakeAsync, CancellationToken.None);
        }

        // Whoever asked may stop waiting. The audit itself goes on to its end, for the others who wait for it
        // and for the next who asks.
        return audit.WaitAsync(cancellationToken);
    }

    public void Dispose() => KeepFor(TimeSpan.Zero);

    /// <summary>One audit: the engine is read once, and then this Mac.</summary>
    internal static Task<Result<LeakAudit, Error>> MakeAsync(IEngineGateway engine, IMachineAddresses machine, CancellationToken cancellation) =>

        // An engine that does not answer is said as that, and this Mac is then not asked anything either.
        engine.ReadRunningAsync(cancellation)
            .Map(async running => LeakRules.Audit(running, await machine.ReadIpv6Async(cancellation)));

    private async Task<Result<LeakAudit, Error>> MakeAsync()
    {
        try
        {
            // Not with the token of whoever asked first: the audit is everyone's who waits for it. What bounds
            // it is what bounds each of its readings, the engine's client and this Mac's table.
            var audit = await make(CancellationToken.None);

            // An engine that did not answer is kept as long as an audit is: whoever asks in the same few
            // seconds is told the same, and an engine that is in trouble is not asked by each of them.
            KeepFor(HandedAgainFor);
            return audit;
        }
        catch
        {
            // A defect in what makes the audit reaches whoever waited, and is not kept for the next who asks.
            KeepFor(TimeSpan.Zero);
            throw;
        }
    }

    private void KeepFor(TimeSpan howLong)
    {
        lock (_gate)
        {
            _forgetting?.Dispose();
            _forgetting = null;
            if (howLong <= TimeSpan.Zero)
            {
                _audit = null;
                return;
            }

            // SECURITY INVARIANT: nothing of an audit is kept beyond the time it is handed again for. The time
            // begins when the audit is finished, and a timer that fires once ends it. It asks nothing.
            _forgetting = time.CreateTimer(_ => KeepFor(TimeSpan.Zero), state: null, howLong, Timeout.InfiniteTimeSpan);
        }
    }
}
