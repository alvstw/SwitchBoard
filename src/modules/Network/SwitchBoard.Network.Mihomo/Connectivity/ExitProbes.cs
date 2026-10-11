using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;

namespace SwitchBoard.Network.Mihomo.Connectivity;

/// <summary>
/// Do the exits in use work? Every exit a group ends at now is asked for a page through the engine. One that
/// does not answer is enough for a no: which exit, and whether another works, is the next probe's question.
/// </summary>
internal sealed class ExitSelectedProbe(EngineExits exits) : INetworkProbe
{
    public ProbeKind Kind => ProbeKind.ExitSelected;

    public async Task<ProbeReply> AskAsync(CancellationToken cancellationToken)
    {
        if (await exits.ListAsync(cancellationToken) is not { } listed)
        {
            return ProbeReply.CouldNotAsk;
        }

        // Everything leaves directly or is refused: there is no exit to ask about.
        if (listed.InUse.Count == 0)
        {
            return ProbeReply.DoesNotApply;
        }

        var answers = await Task.WhenAll(listed.InUse.Take(MonitorOptions.MostExitsInOneRound).Select(exit => exits.AnswersAsync(exit, cancellationToken)));
        return answers.Any(answer => answer == false) ? ProbeReply.No
            : answers.Any(answer => answer is null) ? ProbeReply.CouldNotAsk
            : ProbeReply.Yes;
    }
}

/// <summary>
/// Does any exit work? Asked only while the exits in use do not. The exits in use are asked again, and then
/// the others the groups could end at, a few at a time, until one answers.
/// </summary>
internal sealed class ExitAnyProbe(EngineExits exits) : INetworkProbe
{
    public ProbeKind Kind => ProbeKind.ExitAny;

    public async Task<ProbeReply> AskAsync(CancellationToken cancellationToken)
    {
        if (await exits.ListAsync(cancellationToken) is not { } listed)
        {
            return ProbeReply.CouldNotAsk;
        }

        var candidates = listed.InUse.Concat(listed.Others).Take(MonitorOptions.MostExitsInOneRound).ToList();
        if (candidates.Count == 0)
        {
            return ProbeReply.DoesNotApply;
        }

        var answers = await Task.WhenAll(candidates.Select(exit => exits.AnswersAsync(exit, cancellationToken)));
        return answers.Any(answer => answer == true) ? ProbeReply.Yes
            : answers.All(answer => answer is null) ? ProbeReply.CouldNotAsk
            : ProbeReply.No;
    }
}

/// <summary>
/// Does the Internet answer outside the tunnel? Asked of the engine's own direct connection, which leaves
/// around every exit, and only while something else is failing.
/// </summary>
internal sealed class DirectEngineProbe(EngineExits exits) : INetworkProbe
{
    public ProbeKind Kind => ProbeKind.DirectEngine;

    public async Task<ProbeReply> AskAsync(CancellationToken cancellationToken) =>
        await exits.AnswersAsync(EngineExits.Direct, cancellationToken) switch
        {
            true => ProbeReply.Yes,
            false => ProbeReply.No,
            null => ProbeReply.CouldNotAsk,
        };
}
