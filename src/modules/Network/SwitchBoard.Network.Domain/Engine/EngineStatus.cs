using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Contracts.Routing;

namespace SwitchBoard.Network.Domain.Engine;

/// <summary>What the engine reports about itself at one instant, and how its controller is exposed.</summary>
public sealed record EngineStatus(
    string Version,
    RoutingMode Mode,
    TunnelStatus Tunnel,
    InboundStatus Inbound,
    ControllerStatus Controller,
    string? OutboundInterface,
    bool Ipv6Enabled);

/// <summary>The virtual network device through which the engine captures the machine's traffic.</summary>
public sealed record TunnelStatus(bool Enabled, string? Device, string? Stack);

/// <summary>The listener through which clients hand traffic to the engine explicitly.</summary>
public sealed record InboundStatus(int ProxyPort, bool AllowLan);

/// <summary>
/// The engine's controller as SwitchBoard finds it: the transport SwitchBoard uses, and whether anything else on
/// this machine could use the controller too. SwitchBoard owns this state and checks it, rather than assuming it.
/// </summary>
public sealed record ControllerStatus(ControllerTransport Transport, ControllerExposure Exposure)
{
    /// <summary>The only state in which SwitchBoard's own access control is the only way to steer the engine.</summary>
    public bool IsExclusive => Transport == ControllerTransport.UnixSocket && Exposure == ControllerExposure.Closed;
}
