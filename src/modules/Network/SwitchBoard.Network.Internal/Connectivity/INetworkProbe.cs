using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;

namespace SwitchBoard.Network.Internal.Connectivity;

/// <summary>
/// One probe: one question, one path, one deadline. It is asked again and again by the monitor, and each time
/// it answers once. It never throws for what it finds: nothing answering is an answer.
/// </summary>
public interface INetworkProbe
{
    ProbeKind Kind { get; }

    /// <summary>
    /// Asks once, within the probe's own deadline. <see cref="ProbeReply.CouldNotAsk"/> when what it asks
    /// through did not answer, and <see cref="ProbeReply.DoesNotApply"/> when its question does not apply now.
    /// </summary>
    Task<ProbeReply> AskAsync(CancellationToken cancellationToken);
}
