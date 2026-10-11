namespace SwitchBoard.Network.Internal.Connectivity;

/// <summary>
/// How the monitor's probes are set up. The servers the probes use are settings, and the values here are the
/// ones the owner agreed to: three pages that answer with nothing, from three operators. Whether the monitor
/// asks anything at all is not a setting: that is the recovery mode, which is stored and is set by an
/// administrator.
/// </summary>
public sealed class MonitorOptions
{
    public const string SectionName = "Network:Monitor";

    /// <summary>The pages the probes ask for when none are named.</summary>
    public static readonly IReadOnlyList<string> AgreedPages =
    [
        "https://www.gstatic.com/generate_204",
        "https://cp.cloudflare.com/generate_204",
        "https://captive.apple.com/hotspot-detect.html",
    ];

    public const int LowestDeadlineSeconds = 1;

    /// <summary>
    /// The longest one request for a page may be given. A probe waits for two of them at most, the first page
    /// and then the others together, and the monitor gives up on a probe that has taken longer than that.
    /// </summary>
    public const int HighestDeadlineSeconds = 10;
    public const int MostPages = 6;

    /// <summary>The most exits one round asks the engine to test. A configuration can have hundreds.</summary>
    public const int MostExitsInOneRound = 8;

    /// <summary>
    /// The pages asked for through the exits, through the engine's own direct connection, and as a client. A
    /// probe is up when any one of them answers, so one site's outage changes nothing. When none are named,
    /// the agreed ones are used.
    /// </summary>
    public IList<string> Pages { get; } = [];

    /// <summary>How long one request for a page may take.</summary>
    public int PageDeadlineSeconds { get; set; } = 5;

    /// <summary>The name looked up to see whether the engine's resolver answers. When none is given, the first page's.</summary>
    public string? ResolvedName { get; set; }

    public IReadOnlyList<string> PagesInUse => Pages.Count > 0 ? [.. Pages] : AgreedPages;

    public TimeSpan PageDeadline => TimeSpan.FromSeconds(PageDeadlineSeconds);
}
