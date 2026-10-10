using SwitchBoard.Domain.Shared.Engine;
using SwitchBoard.Domain.Shared.Routing;

namespace SwitchBoard.Application.Contracts.Engine;

public sealed record EngineStatusDto(
    string Version,
    RoutingMode Mode,
    TunnelStatusDto Tunnel,
    InboundStatusDto Inbound,
    ControllerStatusDto Controller,
    string? OutboundInterface,
    bool Ipv6Enabled);

public sealed record TunnelStatusDto(bool Enabled, string? Device, string? Stack);

public sealed record InboundStatusDto(int MixedPort, bool AllowLan);

/// <param name="Transport">How SwitchBoard reaches the engine's controller.</param>
/// <param name="Exposure">Whether anything else on this machine can reach it.</param>
/// <param name="IsExclusive">True only when SwitchBoard's own access control is the only way to steer the engine.</param>
public sealed record ControllerStatusDto(ControllerTransport Transport, ControllerExposure Exposure, bool IsExclusive);
