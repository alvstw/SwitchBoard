using System.Collections.Immutable;
using SwitchBoard.Network.Contracts.Connectivity;

namespace SwitchBoard.Network.Domain.Connectivity;

/// <summary>
/// What a network is known by: its gateway's address and the range that gateway is in. Both can be forged, and
/// many networks use the same ones, so knowing a network never puts anything in order: it can only show that
/// something is not as it was.
/// </summary>
public readonly record struct NetworkIdentity(HostAddress Gateway, AddressRange Range);

/// <summary>One network that was seen, and its gateway's hardware address.</summary>
/// <param name="First">The hardware address its gateway had when the network was first seen. It is never replaced.</param>
/// <param name="FirstSeenAt">When that was.</param>
/// <param name="Latest">The hardware address its gateway had when the network was last seen.</param>
/// <param name="LastSeenAt">When that was.</param>
public sealed record KnownNetwork(
    NetworkIdentity Network,
    HardwareAddress First,
    DateTimeOffset FirstSeenAt,
    HardwareAddress Latest,
    DateTimeOffset LastSeenAt);

/// <summary>
/// The networks that are remembered, each with its gateway's hardware address. It is a value: seeing a network
/// answers with what is remembered afterwards and changes nothing that was handed out before.
/// </summary>
public sealed class KnownNetworks
{
    /// <summary>The most networks that are remembered.</summary>
    public const int Most = RouteConsts.MostNetworksRemembered;

    private readonly ImmutableDictionary<NetworkIdentity, KnownNetwork> _networks;

    private KnownNetworks(ImmutableDictionary<NetworkIdentity, KnownNetwork> networks) => _networks = networks;

    /// <summary>No network has been seen.</summary>
    public static KnownNetworks None { get; } = new(ImmutableDictionary<NetworkIdentity, KnownNetwork>.Empty);

    public int Count => _networks.Count;

    /// <summary>What is remembered of a network, or null when it was never seen or has been forgotten.</summary>
    public KnownNetwork? Find(NetworkIdentity network) => _networks.GetValueOrDefault(network);

    /// <summary>
    /// What is remembered once a network has been seen with its gateway at a hardware address. The address it
    /// was first seen with stays; the latest one is replaced. A network that is new takes the place of the one
    /// seen longest ago when there is no room: nothing here grows without a bound.
    /// </summary>
    public KnownNetworks Seeing(NetworkIdentity network, HardwareAddress hardware, DateTimeOffset at)
    {
        if (_networks.TryGetValue(network, out var known))
        {
            return new KnownNetworks(_networks.SetItem(network, known with { Latest = hardware, LastSeenAt = at }));
        }

        var networks = _networks;
        if (networks.Count >= Most)
        {
            var oldest = networks.Values.MinBy(seen => (seen.LastSeenAt, seen.FirstSeenAt))!;
            networks = networks.Remove(oldest.Network);
        }

        return new KnownNetworks(networks.Add(network, new KnownNetwork(network, hardware, at, hardware, at)));
    }
}
