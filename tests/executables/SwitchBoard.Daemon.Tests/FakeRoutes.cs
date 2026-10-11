using System.Globalization;
using System.Net;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;

namespace SwitchBoard.Daemon.Tests;

/// <summary>
/// This Mac's routes as a test says they are, so that no API test reads the route table of the machine it runs
/// on. It stands in for the source, for the macOS that is running, and for what the engine says of its tunnel.
/// </summary>
/// <remarks>
/// Left alone it is a Mac on an ordinary network whose engine cannot be asked: nothing is found, nothing
/// changes, and so nothing is written to the daemon's log by it.
/// </remarks>
internal sealed class FakeRoutes : IRouteSource, IRunningSystem, IEngineFacts
{
    public const string Link = "en0";
    public const string Tunnel = "utun8";
    public const string Router = "192.168.20.1";
    public const string RouterAt = "02:11:22:33:44:01";

    private int _asked;

    /// <summary>How many times the source was asked.</summary>
    public int Asked => Volatile.Read(ref _asked);

    /// <summary>What the source answers. A test changes it between two readings.</summary>
    public RouteReading Reading { get; set; } = Read(OrdinaryNetwork());

    /// <summary>What the source does in place of answering, when a test gives it something: fail, or wait.</summary>
    public Func<RouteReading>? Answer { get; set; }

    /// <summary>The macOS this daemon is told it runs on: the version the source says it was verified on.</summary>
    public string? RunningVersion { get; set; } = "27.0.1";

    /// <summary>What the engine says of itself, or null when it cannot be asked.</summary>
    public EngineFacts? Engine { get; set; }

    public string Name => "made-up";

    public VerifiedVersions VerifiedOn { get; } = VerifiedVersions.Of("27.0.1", "27.0.1");

    public static EngineFacts TunnelOn => new(ProxyPort: 7890, TunnelEnabled: true, TunnelDevice: Tunnel);

    RouteReading IRouteSource.Read()
    {
        Interlocked.Increment(ref _asked);
        return Answer is { } answer ? answer() : Reading;
    }

    MacOSVersion? IRunningSystem.Version() => RunningVersion is null ? null : MacOSVersion.Create(RunningVersion).Value;

    Task<EngineFacts?> IEngineFacts.ReadAsync(CancellationToken cancellationToken) => Task.FromResult(Engine);

    // ---- a made-up Mac -----------------------------------------------------------------------------------------

    public static RouteReading Read(RouteTable table, Lease? lease = null, ResolvedRouter? resolved = null) =>
        new(Observed<RouteTable>.Of(table), Observed<Lease>.Of(lease ?? Lease.None), Observed<RouterSaid>.Of(resolved is null ? RouterSaid.Nothing : new RouterSaid(resolved)));

    /// <summary>What the system's configuration holds when the system resolved the made-up Mac's router at a hardware address.</summary>
    public static ResolvedRouter ResolvedAt(string at) => new(Address(Router), Hardware(at), Interface(Link));

    /// <summary>
    /// The same Mac behind the tunnel as macOS hands it to an account it does not tell neighbours to: no
    /// neighbour's entry for the gateway.
    /// </summary>
    public static RouteTable BehindTheTunnelUntold() =>
        new([.. BehindTheTunnel().Routes.Where(route => !route.Is(RouteTraits.Neighbour))], CutShort: false);

    /// <summary>A Mac on an ordinary network, with whatever a test adds: the link's own routes, and no tunnel's.</summary>
    public static RouteTable OrdinaryNetwork(string routerAt = RouterAt, params Route[] more) => new(
        [
            Through("0.0.0.0/0", Router, Link),
            Through("127.0.0.0/8", "127.0.0.1", "lo0"),
            DirectlyOn("192.168.20.0/24", Link),
            DirectlyOn("192.168.20.1/32", Link),
            new Route(Range("192.168.20.1/32"), Interface(Link), null, Hardware(routerAt), RouteTraits.Up | RouteTraits.Neighbour),
            .. more,
        ],
        CutShort: false);

    /// <summary>The same Mac behind the engine's tunnel: the eight routes the engine installs in place of one for everything.</summary>
    public static RouteTable BehindTheTunnel(string routerAt = RouterAt, params Route[] more) => OrdinaryNetwork(
        routerAt,
        [
            .. new[] { "1.0.0.0/8", "2.0.0.0/7", "4.0.0.0/6", "8.0.0.0/5", "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/2", "128.0.0.0/1" }.Select(range => Through(range, "198.18.0.1", Tunnel)),
            .. more,
        ]);

    public static Route Through(string range, string gateway, string by) =>
        new(Range(range), Interface(by), Address(gateway), null, RouteTraits.Up | RouteTraits.ThroughGateway);

    public static Route DirectlyOn(string range, string by) => new(Range(range), Interface(by), null, null, RouteTraits.Up);

    public static Lease LeaseWith(params (string Range, string Router)[] routes) => new(
        Held: true,
        [new ClasslessRoutesOption(121, [.. routes.Select(route => new PushedRoute(Range(route.Range), Address(route.Router)))], Understood: true, CutShort: false)]);

    private static HostAddress Address(string text) =>
        HostAddress.TryFromBytes(IPAddress.Parse(text).GetAddressBytes(), out var address) ? address : throw new FormatException($"'{text}' is no address.");

    private static AddressRange Range(string text)
    {
        var parts = text.Split('/');
        return AddressRange.Create(Address(parts[0]), int.Parse(parts[1], CultureInfo.InvariantCulture)).Value;
    }

    private static HardwareAddress Hardware(string text) =>
        HardwareAddress.TryFromBytes([.. text.Split(':').Select(part => byte.Parse(part, NumberStyles.HexNumber, CultureInfo.InvariantCulture))], out var address)
            ? address
            : throw new FormatException($"'{text}' is no hardware address.");

    private static InterfaceName Interface(string name) => InterfaceName.Create(name).Value;
}
