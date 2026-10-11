using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;

namespace SwitchBoard.Network.MacOS.Tests;

/// <summary>
/// Whether the engine holds the traffic: the engine says which interface is its tunnel, and this machine's own
/// routing says whether a packet for a public address would leave by it. What the routing says is a test's to
/// say here, except in the one test that asks this machine about an interface it does not have.
/// </summary>
public sealed class EngineTunnelProbeTests
{
    [Fact]
    public async Task The_tunnel_is_asked_about_only_when_the_engine_can_be_asked_and_says_it_has_one()
    {
        var asked = new List<string>();
        bool Holds(string device)
        {
            asked.Add(device);
            return device == StubEngineFacts.Tunnel;
        }

        Assert.Equal(ProbeReply.CouldNotAsk, await new EngineTunnelProbe(StubEngineFacts.Silent, Holds).AskAsync(CancellationToken.None));
        Assert.Equal(ProbeReply.DoesNotApply, await new EngineTunnelProbe(StubEngineFacts.NothingOn, Holds).AskAsync(CancellationToken.None));
        Assert.Empty(asked);

        Assert.Equal(ProbeReply.Yes, await new EngineTunnelProbe(StubEngineFacts.TunnelOn, Holds).AskAsync(CancellationToken.None));
        Assert.Equal(["utun8"], asked);
    }

    // The engine's settings say the tunnel is on. An interface that is not there, one the route does not land
    // on, and settings that name none are each a tunnel that does not hold the traffic.
    [Fact]
    public async Task A_tunnel_that_is_on_and_does_not_hold_the_traffic_is_a_no()
    {
        var elsewhere = new StubEngineFacts(new EngineFacts(ProxyPort: 7890, TunnelEnabled: true, TunnelDevice: "utun9"));

        Assert.Equal(ProbeReply.No, await new EngineTunnelProbe(elsewhere, device => device == StubEngineFacts.Tunnel).AskAsync(CancellationToken.None));
        Assert.Equal(ProbeReply.No, await new EngineTunnelProbe(StubEngineFacts.TunnelOn, _ => false).AskAsync(CancellationToken.None));
        Assert.Equal(ProbeReply.No, await new EngineTunnelProbe(StubEngineFacts.TunnelUnnamed, _ => true).AskAsync(CancellationToken.None));
    }

    // Asked of this machine for real, about an interface no machine has. It reads the interface table and sends
    // nothing; the lookup of a route is never reached.
    [Fact]
    public void An_interface_that_is_not_there_does_not_hold_the_traffic()
    {
        Assert.False(MachineRoute.LandsOn("switchboard-no-such-interface"));
        Assert.False(MachineRoute.LandsOn(string.Empty));
    }
}
