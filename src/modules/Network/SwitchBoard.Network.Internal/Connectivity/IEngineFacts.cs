namespace SwitchBoard.Network.Internal.Connectivity;

/// <summary>
/// The few things about the engine that a probe on this Mac has to know before it can put its question: where
/// the engine's proxy port is, and whether it has a tunnel and which. Asked of the engine itself, and remembered
/// for a few seconds, so that probes that are asked together ask the engine once.
/// </summary>
public interface IEngineFacts
{
    /// <summary>What the engine says now, or null when it could not be asked.</summary>
    Task<EngineFacts?> ReadAsync(CancellationToken cancellationToken);
}

/// <param name="ProxyPort">The loopback port programs hand traffic to explicitly, or 0 when the engine has none.</param>
/// <param name="TunnelEnabled">Whether the engine's own settings say its tunnel is on.</param>
/// <param name="TunnelDevice">The tunnel's interface, as the engine names it, when it has one.</param>
public sealed record EngineFacts(int ProxyPort, bool TunnelEnabled, string? TunnelDevice);
