namespace SwitchBoard.Network.Contracts.Engine;

/// <summary>
/// One thing the leak audit looks at in the running engine. Every audit says something about each of these:
/// a finding, that it is in order, or that it could not be told. Persisted nowhere; the numbers are still fixed.
/// </summary>
public enum LeakCheck
{
    /// <summary>Whether the rules are applied at all.</summary>
    RoutingMode = 1,

    /// <summary>Whether this Mac's traffic enters the engine.</summary>
    Tunnel = 2,

    /// <summary>Whether other machines can use the engine's inbound ports.</summary>
    InboundPorts = 3,

    /// <summary>Whether the engine runs a server of its own for another protocol.</summary>
    InboundServers = 4,

    /// <summary>Whether IPv6 goes through the tunnel.</summary>
    Ipv6 = 5,

    /// <summary>Whether UDP can leave another way than the rules say.</summary>
    Udp = 6,

    /// <summary>Whether ICMP echo leaves outside the rules.</summary>
    IcmpEcho = 7,

    /// <summary>Whether a proxy group has no member to send through.</summary>
    EmptyProxyGroups = 8,

    /// <summary>Whether a rule takes what no other rule matched.</summary>
    FinalMatch = 9,

    /// <summary>Whether every rule is in force.</summary>
    RulesInForce = 10,

    /// <summary>Whether the engine runs at its debug log level.</summary>
    LogLevel = 11,

    /// <summary>Listeners and tunnels to fixed targets beside the inbound ports.</summary>
    Listeners = 12,

    /// <summary>Which resolvers the engine asks, and whom it answers.</summary>
    Dns = 13,
}
