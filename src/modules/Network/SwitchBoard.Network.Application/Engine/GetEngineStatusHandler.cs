using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Internal.Engine;

namespace SwitchBoard.Network.Application.Engine;

public static class GetEngineStatusHandler
{
    public static Task<Result<EngineStatusDto, Error>> Handle(
        GetEngineStatus query,
        IEngineGateway engine,
        CancellationToken cancellation) =>
        engine.GetStatusAsync(cancellation).Map(status => new EngineStatusDto(
            status.Version,
            status.Mode,
            new TunnelStatusDto(status.Tunnel.Enabled, status.Tunnel.Device, status.Tunnel.Stack),
            new InboundStatusDto(status.Inbound.ProxyPort, status.Inbound.AllowLan),
            new ControllerStatusDto(status.Controller.Transport, status.Controller.Exposure, status.Controller.IsExclusive),
            status.OutboundInterface,
            status.Ipv6Enabled));
}
