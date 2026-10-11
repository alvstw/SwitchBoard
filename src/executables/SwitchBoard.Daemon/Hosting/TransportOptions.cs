using SwitchBoard.Transport;

namespace SwitchBoard.Daemon.Hosting;

/// <summary>
/// Where the daemon finds the identity it serves with. There is no setting that turns serving over TLS off:
/// a daemon with no identity does not start.
/// </summary>
public sealed class TransportOptions
{
    public const string SectionName = "Transport";

    /// <summary>The daemon's certificate. Anyone may read it: it is what a client binds to.</summary>
    public string? Certificate { get; set; }

    /// <summary>The certificate's key. Nobody outside the daemon's own group may read it.</summary>
    public string? Key { get; set; }

    /// <summary>
    /// The directory of the daemon's own, named <c>scratch</c>, that the Mac keeps the served key in while the
    /// daemon runs. An installed daemon has one; it is emptied at every start.
    /// </summary>
    public string? KeyScratch { get; set; }

    internal ServingSettings ToSettings() => new(Certificate, Key, KeyScratch);
}
