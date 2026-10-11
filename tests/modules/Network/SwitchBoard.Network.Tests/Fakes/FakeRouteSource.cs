using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;

namespace SwitchBoard.Network.Tests.Fakes;

/// <summary>A made-up source of this Mac's routes: it answers what a test tells it to, and counts how often it was asked.</summary>
internal sealed class FakeRouteSource(RouteReading reading) : IRouteSource
{
    private int _asked;

    public int Asked => Volatile.Read(ref _asked);

    /// <summary>What it answers. A test changes it between two readings.</summary>
    public RouteReading Reading { get; set; } = reading;

    /// <summary>What it does in place of answering, when a test gives it something: fail, or wait.</summary>
    public Func<RouteReading>? Answer { get; set; }

    public string Name => "fake";

    public VerifiedVersions VerifiedOn { get; init; } = VerifiedVersions.Of("27.0.1", "27.0.1");

    public RouteReading Read()
    {
        Interlocked.Increment(ref _asked);
        return Answer is { } answer ? answer() : Reading;
    }
}

/// <summary>The macOS a test says this Mac runs.</summary>
internal sealed class FakeRunningSystem(string? version) : IRunningSystem
{
    public static FakeRunningSystem Verified => new("27.0.1");

    public MacOSVersion? Version() => version is null ? null : MacOSVersion.Create(version).Value;
}

/// <summary>The engine's account of itself: what a test says it says, or nothing when it cannot be asked.</summary>
internal sealed class FakeEngineFacts(EngineFacts? facts) : IEngineFacts
{
    private int _asked;

    public int Asked => Volatile.Read(ref _asked);

    public EngineFacts? Facts { get; set; } = facts;

    /// <summary>What it does in place of answering, when a test gives it something: fail, or wait.</summary>
    public Func<CancellationToken, Task<EngineFacts?>>? Answer { get; set; }

    public static FakeEngineFacts TunnelOn(string device = "utun8") => new(new EngineFacts(ProxyPort: 7890, TunnelEnabled: true, TunnelDevice: device));

    public Task<EngineFacts?> ReadAsync(CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _asked);
        return Answer is { } answer ? answer(cancellationToken) : Task.FromResult(Facts);
    }
}
