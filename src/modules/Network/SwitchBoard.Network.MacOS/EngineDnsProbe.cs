using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Options;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;

namespace SwitchBoard.Network.MacOS;

/// <summary>
/// Does the engine's resolver answer? One name is looked up through the system resolver, as a program's would
/// be, with a deadline. While the engine's tunnel is on, the system resolver's questions end at the engine.
/// </summary>
internal sealed class EngineDnsProbe(
    IEngineFacts engine,
    IOptions<MonitorOptions> options,
    Func<string, bool> holdsTheTraffic,
    Func<string, CancellationToken, Task<IPAddress[]>> resolve) : INetworkProbe
{
    public ProbeKind Kind => ProbeKind.EngineDns;

    public async Task<ProbeReply> AskAsync(CancellationToken cancellationToken)
    {
        var facts = await engine.ReadAsync(cancellationToken);
        if (facts is null)
        {
            return ProbeReply.CouldNotAsk;
        }

        // Without the tunnel the system resolver is not the engine's, and its answer says nothing of the engine.
        if (!facts.TunnelEnabled)
        {
            return ProbeReply.DoesNotApply;
        }

        var watch = options.Value;
        if (NameToLookUp(watch) is not { } name)
        {
            return ProbeReply.DoesNotApply;
        }

        // SECURITY INVARIANT: the name is looked up only while this Mac routes public traffic into the engine's
        // tunnel. With the tunnel gone the system resolver asks whatever the network outside names, from the
        // machine's real address, and its answer would be taken for the engine's.
        if (facts.TunnelDevice is not { Length: > 0 } tunnel || !holdsTheTraffic(tunnel))
        {
            return ProbeReply.CouldNotAsk;
        }

        using var ours = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        ours.CancelAfter(watch.PageDeadline);
        try
        {
            // The wait ends at the deadline whether or not the resolver lets go of the lookup then. What is
            // promised is an answer in time, not that a lookup under way can be called off.
            var addresses = await resolve(name, ours.Token).WaitAsync(ours.Token);
            return ProbeReply.From(addresses.Length > 0);
        }
        catch (SocketException)
        {
            return ProbeReply.No;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return ProbeReply.No;
        }
    }

    /// <summary>
    /// The name that is looked up: the one that is set or, when none is, the host of the first page. Null when
    /// that is not a name. An address is not one: it comes back as itself, from no resolver, and would answer
    /// yes for as long as it was asked.
    /// </summary>
    internal static string? NameToLookUp(MonitorOptions watch)
    {
        var name = string.IsNullOrWhiteSpace(watch.ResolvedName)
            ? Uri.TryCreate(watch.PagesInUse.FirstOrDefault(), UriKind.Absolute, out var page) ? page.IdnHost : null
            : watch.ResolvedName;

        return Uri.CheckHostName(name) == UriHostNameType.Dns ? name : null;
    }
}
