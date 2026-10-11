using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Internal.Engine;

namespace SwitchBoard.Daemon.Tests;

/// <summary>This Mac's addresses as a test says they are, so that API tests never read the machine they run on.</summary>
internal sealed class FakeMachine : IMachineAddresses
{
    private int _reads;

    public MachineIpv6 Ipv6 { get; set; } = MachineIpv6.NoGlobalAddress;

    /// <summary>How many times this Mac's addresses were read.</summary>
    public int Reads => Volatile.Read(ref _reads);

    public Task<MachineIpv6> ReadIpv6Async(CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _reads);
        return Task.FromResult(Ipv6);
    }
}
