using Microsoft.Extensions.Options;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;

namespace SwitchBoard.Network.MacOS;

/// <summary>
/// Does a request come back the way a program's would: resolver, tunnel, rules, exit? It is sent with no proxy
/// at all, so it goes where the system routes it, which is into the tunnel while the tunnel is on. Each page is
/// asked for in turn until one answers.
/// </summary>
internal sealed class ClientTunnelProbe(IEngineFacts engine, IOptions<MonitorOptions> options, Func<string, bool> holdsTheTraffic) : INetworkProbe, IDisposable
{
    // Made here and held by this probe alone, for as long as the probe lives. It keeps nothing from one ask to
    // the next: no connection, no cookie.
    private readonly PageClient _pages = PageClient.Direct();

    public ProbeKind Kind => ProbeKind.ClientTunnel;

    public async Task<ProbeReply> AskAsync(CancellationToken cancellationToken)
    {
        var facts = await engine.ReadAsync(cancellationToken);
        if (facts is null)
        {
            return ProbeReply.CouldNotAsk;
        }

        // Without the tunnel a request of this machine's does not pass through the engine, and whether it comes
        // back says nothing of the engine.
        if (!facts.TunnelEnabled)
        {
            return ProbeReply.DoesNotApply;
        }

        // SECURITY INVARIANT: this request is sent only while this Mac routes public traffic into the engine's
        // tunnel. With the tunnel gone it would leave from the machine's real address, which nothing asked it
        // to, and a page that came back that way would be taken for the engine's doing. Whether the tunnel
        // holds the traffic is another probe's question; this one has then learned nothing.
        if (facts.TunnelDevice is not { Length: > 0 } tunnel || !holdsTheTraffic(tunnel))
        {
            return ProbeReply.CouldNotAsk;
        }

        var watch = options.Value;
        return ProbeReply.From(await _pages.AnyAnswersAsync(watch.PagesInUse, watch.PageDeadline, cancellationToken));
    }

    public void Dispose() => _pages.Dispose();
}
