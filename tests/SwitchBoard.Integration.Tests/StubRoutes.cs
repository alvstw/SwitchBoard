using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;

namespace SwitchBoard.Integration.Tests;

/// <summary>
/// Stands where the source of this Mac's routes would be, for tests that exercise the bus rather than the
/// route table. It reads nothing, and counts whoever asks it.
/// </summary>
internal sealed class StubRoutes : IRouteSource
{
    private int _asked;

    public int Asked => Volatile.Read(ref _asked);

    public string Name => "stand-in";

    public VerifiedVersions VerifiedOn { get; } = VerifiedVersions.Of("27.0.1", "27.0.1");

    public RouteReading Read()
    {
        Interlocked.Increment(ref _asked);
        return RouteReading.NotRead(RouteNotToldReason.Failed, "A stand-in reads nothing.");
    }
}
