namespace SwitchBoard.Network.Mihomo;

/// <summary>
/// How to open a raw connection to the engine's controller, for the one component that has to relay the
/// controller's own protocol instead of translating it: the engine UI gateway. Everything else talks to the engine
/// through the domain's ports.
/// </summary>
public sealed class MihomoControllerConnection
{
    private readonly MihomoControllerAddress _address;

    internal MihomoControllerConnection(MihomoControllerAddress address, string? secret)
    {
        _address = address;
        Secret = string.IsNullOrEmpty(secret) ? null : secret;
    }

    /// <summary>The prefix to send requests to. For a Unix socket it is a placeholder that never leaves the machine.</summary>
    public Uri BaseAddress => _address.BaseAddress;

    /// <summary>The engine's own controller secret, when it has one.</summary>
    public string? Secret { get; }

    /// <summary>A handler bound to the controller, with the same rules as every other call: no proxy, no redirects, no cookies.</summary>
    public SocketsHttpHandler CreateHandler() => MihomoServiceCollectionExtensions.CreateHandler(_address);
}
