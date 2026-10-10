using CSharpFunctionalExtensions;
using SwitchBoard.Domain.Engine;
using SwitchBoard.Domain.Routing;
using SwitchBoard.Domain.Shared.Engine;
using SwitchBoard.Domain.Shared.Routing;
using SwitchBoard.Shared.Results;

namespace SwitchBoard.Integration.Tests;

/// <summary>A one-group engine for tests that exercise the bus rather than the engine.</summary>
internal sealed class StubEngine : IProxyGroupRepository, IEngineGateway
{
    private string _selected = "tokyo";

    public List<SelectionChange> Applied { get; } = [];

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
        Applied.Add(change);
        _selected = change.Current.Value;
        return Task.FromResult(UnitResult.Success<Error>());
    }
}
