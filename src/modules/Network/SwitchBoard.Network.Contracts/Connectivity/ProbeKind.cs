namespace SwitchBoard.Network.Contracts.Connectivity;

/// <summary>
/// One question the monitor asks, again and again, about one stretch of the way a program's traffic takes. The
/// stretches nest, which is what locates a fault: when a long stretch fails and a shorter one inside it passes,
/// the fault is in the part only the long one covers.
/// </summary>
public enum ProbeKind
{
    /// <summary>Is the guard really in force? A connection outside the tunnel must be refused at once.</summary>
    GuardEffect = 1,

    /// <summary>Is there a physical interface that is up, with an address and a gateway?</summary>
    LinkPrimary = 2,

    /// <summary>
    /// Does the Internet answer outside the tunnel? Asked of the engine's own direct connection, which fetches a
    /// page over TLS and takes it only with a certificate it trusts.
    /// </summary>
    DirectEngine = 3,

    /// <summary>
    /// The same, asked by the daemon itself from the physical interface: a handshake with an address, checked
    /// against the certificate issued for it. It is the one that can tell that something else answered.
    /// </summary>
    DirectOwn = 4,

    /// <summary>Is the engine's process there?</summary>
    EngineProcess = 5,

    /// <summary>Does the engine's controller answer?</summary>
    EngineController = 6,

    /// <summary>Does the engine hold the traffic: its tunnel is up and a route to a public address lands on it?</summary>
    EngineTunnel = 7,

    /// <summary>Does the engine's resolver answer?</summary>
    EngineDns = 8,

    /// <summary>Do the exits in use work?</summary>
    ExitSelected = 9,

    /// <summary>Does any exit work? Asked only while the exits in use do not.</summary>
    ExitAny = 10,

    /// <summary>Does a request come back through the engine's proxy port?</summary>
    ClientProxy = 11,

    /// <summary>Does a request come back the way a program's would: resolver, tunnel, rules, exit?</summary>
    ClientTunnel = 12,
}
