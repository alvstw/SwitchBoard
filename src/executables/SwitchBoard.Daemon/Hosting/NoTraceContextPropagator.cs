using System.Diagnostics;

namespace SwitchBoard.Daemon.Hosting;

/// <summary>
/// Takes no trace context from a request and puts none on one. A request's trace begins in this program, and
/// ends in it.
/// </summary>
// SECURITY INVARIANT: a caller never chooses the trace its request is filed under. Left alone, the web host
// takes `traceparent`, `tracestate`, and `baggage` from any request, so whoever sent it decides which trace id
// the daemon's own records and answers carry, and what rides along with it. The propagators the runtime offers
// for "no output" and "pass through" still read those headers; this one reads nothing. It writes nothing
// either, so no request the daemon sends, to the engine or to a page a probe asks, says which trace it was
// part of.
internal sealed class NoTraceContextPropagator : DistributedContextPropagator
{
    public override IReadOnlyCollection<string> Fields { get; } = [];

    /// <summary>
    /// Makes this the propagator of the whole program. It has to be called before the host is built: the web
    /// host and every HTTP handler keep the propagator that was current when they were made.
    /// </summary>
    public static void Install() => Current = new NoTraceContextPropagator();

    public override void Inject(Activity? activity, object? carrier, PropagatorSetterCallback? setter)
    {
    }

    public override void ExtractTraceIdAndState(object? carrier, PropagatorGetterCallback? getter, out string? traceId, out string? traceState)
    {
        traceId = null;
        traceState = null;
    }

    public override IEnumerable<KeyValuePair<string, string?>>? ExtractBaggage(object? carrier, PropagatorGetterCallback? getter) => null;
}
