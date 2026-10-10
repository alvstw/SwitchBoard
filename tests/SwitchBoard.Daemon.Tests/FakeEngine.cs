using CSharpFunctionalExtensions;
using SwitchBoard.Domain.Engine;
using SwitchBoard.Domain.Routing;
using SwitchBoard.Domain.Shared.Engine;
using SwitchBoard.Domain.Shared.Routing;
using SwitchBoard.Shared.Results;

namespace SwitchBoard.Daemon.Tests;

/// <summary>An in-memory engine behind the domain's ports, so API tests never touch a real mihomo.</summary>
internal sealed class FakeEngine : IProxyGroupRepository, IEngineGateway
{
    private static readonly EngineUnavailableError Unreachable = new("The engine's controller could not be reached.");

    private readonly Lock _gate = new();
    private string _exitSelection = "tokyo";

    public List<SelectionChange> Applied { get; } = [];

    public bool Unavailable { get; set; }

    public Task<Result<EngineStatus, Error>> GetStatusAsync(CancellationToken cancellationToken) =>
        Task.FromResult(Unavailable
            ? Result.Failure<EngineStatus, Error>(Unreachable)
            : new EngineStatus(
                "1.19.31",
                RoutingMode.Rule,
                new TunnelStatus(true, "utun8", "gVisor"),
                new InboundStatus(7890, true),
                new ControllerStatus(ControllerTransport.UnixSocket, ControllerExposure.Closed),
                "en0",
                false));

    public Task<Result<IReadOnlyList<ProxyGroup>, Error>> GetListAsync(CancellationToken cancellationToken)
    {
        if (Unavailable)
        {
            return Task.FromResult(Result.Failure<IReadOnlyList<ProxyGroup>, Error>(Unreachable));
        }

        lock (_gate)
        {
            return Task.FromResult(Result.Success<IReadOnlyList<ProxyGroup>, Error>(
            [
                Group("Exit", ProxyGroupKind.Selector, _exitSelection, "tokyo", "seattle", "DIRECT"),
                Group("Auto", ProxyGroupKind.Fallback, "tokyo", "tokyo", "seattle"),
            ]));
        }
    }

    public async Task<Result<ProxyGroup, Error>> GetAsync(ProxyName name, CancellationToken cancellationToken) =>
        (await GetListAsync(cancellationToken)).Bind(groups => Maybe
            .From(groups.FirstOrDefault(group => group.Name == name))
            .ToResult<ProxyGroup, Error>(new NotFoundError("Proxy group", name.Value)));

    public Task<UnitResult<Error>> ApplyAsync(SelectionChange change, CancellationToken cancellationToken)
    {
        if (Unavailable)
        {
            return Task.FromResult(UnitResult.Failure<Error>(Unreachable));
        }

        lock (_gate)
        {
            Applied.Add(change);
            _exitSelection = change.Current.Value;
        }

        return Task.FromResult(UnitResult.Success<Error>());
    }

    private static ProxyGroup Group(string name, ProxyGroupKind kind, string selected, params string[] members) => new(
        ProxyName.Create(name).Value,
        kind,
        members.Select(member => ProxyName.Create(member).Value),
        ProxyName.Create(selected).Value);
}
