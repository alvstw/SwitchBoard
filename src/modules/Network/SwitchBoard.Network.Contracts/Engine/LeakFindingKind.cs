namespace SwitchBoard.Network.Contracts.Engine;

/// <summary>
/// What a finding of the leak audit is: one thing about the running engine that lets traffic leave another way
/// than the rules say, or lets something reach this Mac through the engine. The names are SwitchBoard's own,
/// and a kind always matters the same amount: see <see cref="LeakSeverity"/>.
/// </summary>
public enum LeakFindingKind
{
    /// <summary>The routing mode sends every connection directly.</summary>
    EverythingLeavesDirect = 1,

    /// <summary>The routing mode sends every connection to one group's selection, and no rule applies.</summary>
    RulesNotApplied = 2,

    /// <summary>The tunnel is off, so this Mac's traffic does not enter the engine.</summary>
    TunnelOff = 3,

    /// <summary>The tunnel is on and the engine does not set this Mac's routes to it.</summary>
    TunnelRoutesOff = 4,

    /// <summary>Inbound ports accept connections from other machines, and nothing is known to ask those for a user name and password.</summary>
    InboundOpen = 5,

    /// <summary>Inbound ports accept connections from other machines and ask each for a user name and password.</summary>
    InboundOpenWithAuthentication = 6,

    /// <summary>The engine runs a server of its own for another protocol.</summary>
    InboundServerRunning = 7,

    /// <summary>The tunnel carries no IPv6 and this Mac has a global IPv6 address.</summary>
    Ipv6AroundTunnel = 8,

    /// <summary>The tunnel carries no IPv6, and this Mac has no global IPv6 address, or that could not be read.</summary>
    Ipv6NotCarried = 9,

    /// <summary>UDP that the rules send to an exit can leave directly.</summary>
    UdpCanLeaveDirect = 10,

    /// <summary>UDP passes over rules whose proxy carries none, and a later rule takes it.</summary>
    UdpPassesOverRules = 11,

    /// <summary>The tunnel forwards ICMP echo directly, outside the rules.</summary>
    IcmpEchoLeavesDirect = 12,

    /// <summary>A proxy group has no member, and a rule in force sends traffic to it.</summary>
    EmptyProxyGroupInUse = 13,

    /// <summary>A proxy group has no member, and no rule in force is seen to send traffic to it.</summary>
    EmptyProxyGroup = 14,

    /// <summary>No final match is in force, so what no rule matches leaves directly.</summary>
    NoFinalMatch = 15,

    /// <summary>A rule has been switched off while the engine runs.</summary>
    RuleSwitchedOff = 16,

    /// <summary>The engine runs at its debug log level.</summary>
    DebugLogLevel = 17,
}
