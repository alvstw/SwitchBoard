using System.Net;
using Microsoft.Extensions.Options;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;

namespace SwitchBoard.Network.MacOS;

/// <summary>
/// Does a request come back through the engine's proxy port? It is the way a program takes that is told to use
/// the proxy: the port, the rules, an exit, and back. Each page is asked for in turn until one answers.
/// </summary>
internal sealed class ClientProxyProbe(IEngineFacts engine, IOptions<MonitorOptions> options) : INetworkProbe
{
    public ProbeKind Kind => ProbeKind.ClientProxy;

    public async Task<ProbeReply> AskAsync(CancellationToken cancellationToken)
    {
        var facts = await engine.ReadAsync(cancellationToken);
        if (facts is null)
        {
            return ProbeReply.CouldNotAsk;
        }

        if (facts.ProxyPort == 0)
        {
            return ProbeReply.DoesNotApply;
        }

        // A number that is not a port says nothing of where to ask, so nothing has been learned.
        if (facts.ProxyPort is < IPEndPoint.MinPort or > IPEndPoint.MaxPort)
        {
            return ProbeReply.CouldNotAsk;
        }

        // The proxy is part of what a client is made with, and the port is the engine's to say each time it is
        // asked. So this client is made for one ask and goes with it, and nothing of an earlier ask is left to
        // answer for this one: no connection, and no port the engine has since moved from.
        var watch = options.Value;
        using var pages = PageClient.Through(EngineProxy(facts.ProxyPort));
        return ProbeReply.From(await pages.AnyAnswersAsync(watch.PagesInUse, watch.PageDeadline, cancellationToken));
    }

    // SECURITY INVARIANT: the probe never sends through anything but this machine's own engine port. The proxy's
    // address is loopback and is written here. The engine supplies the port and nothing else, so nothing the
    // engine or its configuration says can send the probe's requests through a proxy on another machine.
    internal static Uri EngineProxy(int port) => new UriBuilder(Uri.UriSchemeHttp, IPAddress.Loopback.ToString(), port).Uri;
}
