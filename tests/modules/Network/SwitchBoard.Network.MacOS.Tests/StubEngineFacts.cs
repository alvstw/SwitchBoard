using SwitchBoard.Network.Internal.Connectivity;

namespace SwitchBoard.Network.MacOS.Tests;

/// <summary>Plays the engine's account of itself: what a test says it says, or nothing when it cannot be asked.</summary>
internal sealed class StubEngineFacts(EngineFacts? facts) : IEngineFacts
{
    /// <summary>An engine that could not be asked.</summary>
    public static StubEngineFacts Silent => new(facts: null);

    /// <summary>The interface the engine names as its tunnel in these tests.</summary>
    public const string Tunnel = "utun8";

    /// <summary>An engine with its tunnel on and no proxy port.</summary>
    public static StubEngineFacts TunnelOn => new(new EngineFacts(ProxyPort: 0, TunnelEnabled: true, TunnelDevice: Tunnel));

    /// <summary>An engine whose settings say its tunnel is on and name no interface for it.</summary>
    public static StubEngineFacts TunnelUnnamed => new(new EngineFacts(ProxyPort: 0, TunnelEnabled: true, TunnelDevice: null));

    /// <summary>An engine with neither a tunnel nor a proxy port.</summary>
    public static StubEngineFacts NothingOn => new(new EngineFacts(ProxyPort: 0, TunnelEnabled: false, TunnelDevice: null));

    /// <summary>An engine whose proxy port is this one, which a test makes a stand-in's.</summary>
    public static StubEngineFacts ProxyOn(int port) => new(new EngineFacts(port, TunnelEnabled: false, TunnelDevice: null));

    public Task<EngineFacts?> ReadAsync(CancellationToken cancellationToken) => Task.FromResult(facts);
}
