using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Application.Engine;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Internal.Engine;

namespace SwitchBoard.Network.Tests.Engine;

public sealed class EngineHandlerTests
{
    private sealed class StubEngine(Result<EngineStatus, Error> answer) : IEngineGateway
    {
        public Task<Result<EngineStatus, Error>> GetStatusAsync(CancellationToken cancellationToken) => Task.FromResult(answer);

        public Task<Result<RunningEngine, Error>> ReadRunningAsync(CancellationToken cancellationToken) =>
            throw new NotSupportedException("These tests ask for the status and for nothing else.");
    }

    [Fact]
    public async Task Status_is_returned_in_the_contracts_shape()
    {
        var status = new EngineStatus(
            "1.19.31",
            RoutingMode.Rule,
            new TunnelStatus(true, "utun8", "gVisor"),
            new InboundStatus(7890, true),
            new ControllerStatus(ControllerTransport.LoopbackTcp, ControllerExposure.Open),
            "en0",
            false);

        var answer = await GetEngineStatusHandler.Handle(new GetEngineStatus(), new StubEngine(status), CancellationToken.None);

        Assert.Equal(
            new EngineStatusDto(
                "1.19.31",
                RoutingMode.Rule,
                new TunnelStatusDto(true, "utun8", "gVisor"),
                new InboundStatusDto(7890, true),
                new ControllerStatusDto(ControllerTransport.LoopbackTcp, ControllerExposure.Open, IsExclusive: false),
                "en0",
                false),
            answer.Value);
    }

    [Fact]
    public async Task An_unavailable_engine_is_a_failure_not_an_exception()
    {
        var unavailable = new EngineUnavailableError("The engine's controller could not be reached.");

        var answer = await GetEngineStatusHandler.Handle(new GetEngineStatus(), new StubEngine(unavailable), CancellationToken.None);

        Assert.Equal(unavailable, answer.Error);
    }
}
