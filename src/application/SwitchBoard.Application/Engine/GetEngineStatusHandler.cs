using CSharpFunctionalExtensions;
using SwitchBoard.Application.Contracts.Engine;
using SwitchBoard.Domain.Engine;
using SwitchBoard.Shared.Results;

namespace SwitchBoard.Application.Engine;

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
            new InboundStatusDto(status.Inbound.MixedPort, status.Inbound.AllowLan),
            new ControllerStatusDto(status.Controller.Transport, status.Controller.Exposure, status.Controller.IsExclusive),
            status.OutboundInterface,
            status.Ipv6Enabled));
}
