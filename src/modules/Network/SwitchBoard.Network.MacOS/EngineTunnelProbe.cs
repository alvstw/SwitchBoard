using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;

namespace SwitchBoard.Network.MacOS;

/// <summary>
/// Does the engine hold the traffic? Its settings name its tunnel; that interface has to be there, and a route
/// to a public address has to land on it. A tunnel that the owner switched off is not asked about.
/// </summary>
internal sealed class EngineTunnelProbe(IEngineFacts facts, Func<string, bool> holdsTheTraffic) : INetworkProbe
{
    public ProbeKind Kind => ProbeKind.EngineTunnel;

    public async Task<ProbeReply> AskAsync(CancellationToken cancellationToken)
    {
        if (await facts.ReadAsync(cancellationToken) is not { } engine)
        {
            return ProbeReply.CouldNotAsk;
        }

        if (!engine.TunnelEnabled)
        {
            return ProbeReply.DoesNotApply;
        }

        return ProbeReply.From(engine.TunnelDevice is { Length: > 0 } device && holdsTheTraffic(device));
    }
}
