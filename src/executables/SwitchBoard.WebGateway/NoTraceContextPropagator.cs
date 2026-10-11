using System.Diagnostics;

namespace SwitchBoard.WebGateway;

/// <summary>
/// Takes no trace context from a request and puts none on one. The gateway files a request under a trace of its
/// own, whatever the browser or a page says about one.
/// </summary>
// SECURITY INVARIANT: a caller never chooses the trace its request is filed under. Left alone, the web host
// takes `traceparent`, `tracestate`, and `baggage` from any request. The propagators the runtime offers for "no
// output" and "pass through" still read those headers; this one reads nothing, and writes nothing. The daemon
// has the same class of its own, because the gateway shares no assembly with it.
internal sealed class NoTraceContextPropagator : DistributedContextPropagator
{
    public override IReadOnlyCollection<string> Fields { get; } = [];

    /// <summary>
    /// Makes this the propagator of the whole program. It has to be called before the host is built: the web
    /// host keeps the propagator that was current when it was made.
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
