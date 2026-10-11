using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Domain.Routing;
using SwitchBoard.Network.Internal.Engine;
using SwitchBoard.Network.Internal.Routing;

namespace SwitchBoard.Daemon.Tests;

/// <summary>An in-memory engine behind the domain's ports, so API tests never touch a real mihomo.</summary>
internal sealed class FakeEngine : IProxyGroupRepository, IEngineGateway
{
    private static readonly EngineUnavailableError Unreachable = new("The engine's controller could not be reached.");

    private readonly Lock _gate = new();
    private string _exitSelection = "tokyo";

    public List<SelectionChange> Applied { get; } = [];

    public bool Unavailable { get; set; }

    /// <summary>What the engine says of itself when the leak audit reads it. A test changes it before it asks.</summary>
    public RunningEngine Running { get; set; } = InOrder;

    /// <summary>How many times the leak audit has read the engine.</summary>
    public int RunningReads { get; private set; }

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

    public Task<Result<RunningEngine, Error>> ReadRunningAsync(CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            RunningReads++;
        }

        return Task.FromResult(Unavailable ? Result.Failure<RunningEngine, Error>(Unreachable) : Running);
    }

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

    public static Told<T> Said<T>(T value, string says) => Told<T>.Of(value, EngineWords.ForAll(says));

    /// <summary>
    /// An engine in which every check of the leak audit that can be told is in order: rules applied, the tunnel
    /// on with its routes and an IPv6 address, the proxy port for this Mac only, and a final match.
    /// </summary>
    public static RunningEngine InOrder { get; } = new(
        "v1.19.31",
        Said(RoutingMode.Rule, "mode: rule"),
        new RunningTunnel(
            Said(true, "tun.enable: true"),
            Said(true, "tun.auto-route: true"),
            Said(true, "tun.inet6-address: fdfe:dcba:9876::1/126"),
            Said(false, "tun.disable-icmp-forwarding: true")),
        new RunningInbound(
            Said<IReadOnlyList<int>>([7890], "mixed-port: 7890, port: 0, socks-port: 0, redir-port: 0, tproxy-port: 0"),
            Said(false, "allow-lan: false"),
            Said(false, "authentication: none"),
            Said<IReadOnlyList<string>>([], "ss-config: empty, vmess-config: empty, tuic-server.enable: false")),
        Said(true, "ipv6: true"),
        Said(false, "log-level: info"),
        Said<IReadOnlyList<RunningRule>>(
            [
                new RunningRule(0, RuleReach.SomeConnections, ProxyName.Create("Exit").Value, false, EngineWords.ForAll("rules[0]: DomainSuffix,example.test,Exit")),
                new RunningRule(1, RuleReach.Everything, ProxyName.Create("Exit").Value, false, EngineWords.ForAll("rules[1]: Match,Exit")),
            ],
            "rules: 2"),
        Said(
            new RunningProxies(new RunningProxy[]
            {
                new(ProxyName.Create("DIRECT").Value, ProxyKind.Direct, true, [], null, EngineWords.ForAll("proxies.DIRECT: Direct, udp: true")),
                new(ProxyName.Create("tokyo").Value, ProxyKind.Exit, true, [], null, EngineWords.ForAll("proxies.tokyo: WireGuard, udp: true")),
                new(ProxyName.Create("Exit").Value, ProxyKind.Group, true, [ProxyName.Create("tokyo").Value, ProxyName.Create("DIRECT").Value], ProxyName.Create("tokyo").Value, EngineWords.ForAll("proxies.Exit: Selector, udp: true, all: tokyo, DIRECT, now: tokyo")),
            }.ToDictionary(proxy => proxy.Name)),
            "proxies: 3"));

    private static ProxyGroup Group(string name, ProxyGroupKind kind, string selected, params string[] members) => new(
        ProxyName.Create(name).Value,
        kind,
        members.Select(member => ProxyName.Create(member).Value),
        ProxyName.Create(selected).Value);
}
