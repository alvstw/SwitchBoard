using System.Diagnostics.Metrics;
using SwitchBoard.Daemon.Security;

namespace SwitchBoard.Daemon.Hosting;

/// <summary>
/// Hears from the server each time it closes a connection as it arrives, because a listener had as many open as
/// it takes, and has it counted. That is true of the API's listener and of the engine UI's, which is in the
/// same process.
/// </summary>
// SECURITY INVARIANT: a connection that is turned away writes no line of its own. The server would write one
// for each, at a level the daemon's log lets through, and opening connections costs a caller nothing; so that
// line is held back where the log is set up, and the count taken here is what is said, in summary.
internal sealed class TurnedAwayConnections(RefusalLog refusals) : IHostedService, IDisposable
{
    /// <summary>The server's own meter, and the one count of its that is wanted.</summary>
    internal const string ServerMeter = "Microsoft.AspNetCore.Server.Kestrel";
    internal const string RejectedConnections = "kestrel.rejected_connections";

    private readonly MeterListener _listener = new();

    public Task StartAsync(CancellationToken cancellationToken)
    {
        _listener.InstrumentPublished = static (instrument, listener) =>
        {
            if (instrument.Meter.Name == ServerMeter && instrument.Name == RejectedConnections)
            {
                listener.EnableMeasurementEvents(instrument);
            }
        };
        _listener.SetMeasurementEventCallback<long>((_, count, _, _) => refusals.ConnectionsTurnedAway(count));
        _listener.Start();
        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken)
    {
        _listener.Dispose();
        return Task.CompletedTask;
    }

    public void Dispose() => _listener.Dispose();
}
