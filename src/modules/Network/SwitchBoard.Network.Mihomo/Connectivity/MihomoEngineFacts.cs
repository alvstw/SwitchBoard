using SwitchBoard.Network.Internal.Connectivity;

namespace SwitchBoard.Network.Mihomo.Connectivity;

/// <summary>
/// What the engine says of itself that a probe has to know, read from its settings and kept for a few seconds:
/// probes that are asked together ask the engine once.
/// </summary>
internal sealed class MihomoEngineFacts(MihomoApiClient engine, TimeProvider time) : IEngineFacts
{
    internal static readonly TimeSpan KeptFor = TimeSpan.FromSeconds(3);

    private readonly SemaphoreSlim _one = new(1, 1);
    private (long At, EngineFacts? Facts)? _kept;

    public async Task<EngineFacts?> ReadAsync(CancellationToken cancellationToken)
    {
        await _one.WaitAsync(cancellationToken);
        try
        {
            if (_kept is { } kept && time.GetElapsedTime(kept.At) < KeptFor)
            {
                return kept.Facts;
            }

            var facts = (await engine.GetConfigAsync(cancellationToken)).TryGetValue(out var config)
                ? new EngineFacts(config.MixedPort, config.Tun?.Enable == true, config.Tun?.Device)
                : null;
            _kept = (time.GetTimestamp(), facts);
            return facts;
        }
        finally
        {
            _one.Release();
        }
    }
}
