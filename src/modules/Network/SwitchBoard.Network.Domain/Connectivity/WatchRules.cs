using System.Collections.Immutable;
using SwitchBoard.Network.Contracts.Connectivity;

namespace SwitchBoard.Network.Domain.Connectivity;

/// <summary>
/// The monitor's numbers, in one place. They are the design's, chosen at a desk, and watch mode exists to find
/// out whether they are right.
/// </summary>
public sealed record WatchRules
{
    public static WatchRules Default { get; } = new();

    /// <summary>After a failure or a trigger, every probe is asked at once and then this often.</summary>
    public TimeSpan BurstInterval { get; init; } = TimeSpan.FromSeconds(2);

    /// <summary>A burst lasts this long and then gives way to the steady pace, whatever it found.</summary>
    public TimeSpan BurstLength { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>After a wake, a change of network, or a fresh engine, failures are not counted for this long.</summary>
    public TimeSpan SettlingTime { get; init; } = TimeSpan.FromSeconds(8);

    /// <summary>
    /// How often each probe is asked when nothing is the matter. The controller is asked most often: it is one
    /// request on a local socket, and how soon a silent engine is noticed depends on it.
    /// </summary>
    public ImmutableDictionary<ProbeKind, TimeSpan> Steady { get; init; } = new Dictionary<ProbeKind, TimeSpan>
    {
        [ProbeKind.GuardEffect] = TimeSpan.FromSeconds(15),
        [ProbeKind.LinkPrimary] = TimeSpan.FromSeconds(15),
        [ProbeKind.EngineProcess] = TimeSpan.FromSeconds(5),
        [ProbeKind.EngineController] = TimeSpan.FromSeconds(5),
        [ProbeKind.EngineTunnel] = TimeSpan.FromSeconds(15),
        [ProbeKind.EngineDns] = TimeSpan.FromSeconds(30),
        [ProbeKind.DirectEngine] = TimeSpan.FromSeconds(30),
        [ProbeKind.DirectOwn] = TimeSpan.FromSeconds(30),
        [ProbeKind.ExitSelected] = TimeSpan.FromSeconds(45),
        [ProbeKind.ExitAny] = TimeSpan.FromSeconds(45),
        [ProbeKind.ClientProxy] = TimeSpan.FromSeconds(45),
        [ProbeKind.ClientTunnel] = TimeSpan.FromSeconds(45),
    }.ToImmutableDictionary();

    public TimeSpan SteadyOf(ProbeKind kind) => Steady[kind];
}
