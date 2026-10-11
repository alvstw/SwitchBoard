using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Domain.Routing;
using SwitchBoard.Network.Internal.Engine;
using SwitchBoard.Network.Internal.Routing;

namespace SwitchBoard.Integration.Tests;

/// <summary>A one-group engine for tests that exercise the bus rather than the engine.</summary>
internal sealed class StubEngine : IProxyGroupRepository, IEngineGateway, IMachineAddresses
{
    private string _selected = "tokyo";

    public List<SelectionChange> Applied { get; } = [];

    /// <summary>Run while a change is being applied, for what a caller may do in the middle of its own command.</summary>
    public Action? WhileApplying { get; set; }

    /// <summary>When set, reading throws: a defect in an adapter, as opposed to an unavailable engine.</summary>
    public Exception? Defect { get; set; }

    public Task<Result<EngineStatus, Error>> GetStatusAsync(CancellationToken cancellationToken) =>
        Task.FromResult(Result.Success<EngineStatus, Error>(new EngineStatus(
            "1.19.31",
            RoutingMode.Rule,
            new TunnelStatus(true, "utun8", "gVisor"),
            new InboundStatus(7890, true),
            new ControllerStatus(ControllerTransport.UnixSocket, ControllerExposure.Closed),
            "en0",
            false)));

    /// <summary>
    /// What the leak audit reads: an engine in Global mode with its tunnel on, so that an audit made through
    /// the bus has a finding, something in order, and something it could not tell.
    /// </summary>
    public Task<Result<RunningEngine, Error>> ReadRunningAsync(CancellationToken cancellationToken)
    {
        var notTold = Told<bool>.Not(LeakNotToldReason.NotAnswered);
        return Task.FromResult(Result.Success<RunningEngine, Error>(new RunningEngine(
            "1.19.31",
            Told<RoutingMode>.Of(RoutingMode.Global, EngineWords.ForAll("mode: global")),
            new RunningTunnel(Told<bool>.Of(true, EngineWords.ForAll("tun.enable: true")), Told<bool>.Of(true, EngineWords.ForAll("tun.auto-route: true")), notTold, notTold),
            new RunningInbound(
                Told<IReadOnlyList<int>>.Of([7890], EngineWords.ForAll("mixed-port: 7890")),
                Told<bool>.Of(false, EngineWords.ForAll("allow-lan: false")),
                notTold,
                Told<IReadOnlyList<string>>.Not(LeakNotToldReason.NotAnswered)),
            notTold,
            notTold,
            Told<IReadOnlyList<RunningRule>>.Not(LeakNotToldReason.NotAnswered),
            Told<RunningProxies>.Not(LeakNotToldReason.NotAnswered))));
    }

    /// <summary>This Mac's addresses are not read by a test of the bus: they are said to be unread.</summary>
    public Task<MachineIpv6> ReadIpv6Async(CancellationToken cancellationToken) => Task.FromResult(MachineIpv6.NotRead);

    public Task<Result<IReadOnlyList<ProxyGroup>, Error>> GetListAsync(CancellationToken cancellationToken)
    {
        if (Defect is not null)
        {
            throw Defect;
        }

        var group = new ProxyGroup(
            ProxyName.Create("Exit").Value,
            ProxyGroupKind.Selector,
            [ProxyName.Create("tokyo").Value, ProxyName.Create("seattle").Value],
            ProxyName.Create(_selected).Value);
        return Task.FromResult(Result.Success<IReadOnlyList<ProxyGroup>, Error>([group]));
    }

    public async Task<Result<ProxyGroup, Error>> GetAsync(ProxyName name, CancellationToken cancellationToken) =>
        (await GetListAsync(cancellationToken)).Bind(groups => Maybe
            .From(groups.FirstOrDefault(group => group.Name == name))
            .ToResult<ProxyGroup, Error>(new NotFoundError("Proxy group", name.Value)));

    public Task<UnitResult<Error>> ApplyAsync(SelectionChange change, CancellationToken cancellationToken)
    {
        WhileApplying?.Invoke();
        Applied.Add(change);
        _selected = change.Current.Value;
        return Task.FromResult(UnitResult.Success<Error>());
    }
}
