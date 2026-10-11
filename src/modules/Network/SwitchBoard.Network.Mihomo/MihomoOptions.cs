namespace SwitchBoard.Network.Mihomo;

public sealed class MihomoOptions
{
    public const string SectionName = "Mihomo";

    /// <summary>
    /// Where the engine's controller listens: <c>unix:/absolute/path.sock</c> or a loopback HTTP address such as
    /// <c>http://127.0.0.1:9090</c>.
    /// </summary>
    public string Controller { get; set; } = "http://127.0.0.1:9090";

    /// <summary>The controller's bearer secret, when it has one. Supply it through the environment, not a file.</summary>
    public string? Secret { get; set; }

    public int TimeoutSeconds { get; set; } = 5;

    /// <summary>The engine's conventional controller address, watched when no other address is named.</summary>
    public const string ConventionalTcpController = "http://127.0.0.1:9090";

    /// <summary>
    /// Loopback TCP addresses where an engine controller must not be answering. SwitchBoard probes them, without
    /// credentials, to report whether the controller is exposed to other local processes. An installation names
    /// the address its configuration used to open; when none is named, the conventional one is watched.
    /// </summary>
    /// <remarks>
    /// Empty here on purpose. Configuration adds to a list rather than replacing it, so a default written into
    /// this property would stay in the list beside whatever was configured, and an address nobody asked about
    /// would decide what is reported. The default is applied only where nothing was configured.
    /// </remarks>
    public IList<string> WatchedTcpControllers { get; } = [];
}
