using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;

namespace SwitchBoard.Network.Mihomo.Connectivity;

/// <summary>Does the engine's controller answer? One request for its version, on its socket, within a second.</summary>
internal sealed class EngineControllerProbe(MihomoApiClient engine, TimeProvider time) : INetworkProbe
{
    internal static readonly TimeSpan Deadline = TimeSpan.FromSeconds(1);

    public ProbeKind Kind => ProbeKind.EngineController;

    public async Task<ProbeReply> AskAsync(CancellationToken cancellationToken)
    {
        using var deadline = new CancellationTokenSource(Deadline, time);
        using var either = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, deadline.Token);
        try
        {
            return ProbeReply.From((await engine.GetVersionAsync(either.Token)).IsSuccess);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return ProbeReply.No;
        }
    }
}
