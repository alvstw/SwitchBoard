using SwitchBoard.Transport;

namespace SwitchBoard.WebGateway;

/// <summary>
/// Where the gateway finds the identity it serves the dashboard with. There is no setting that turns serving
/// over TLS off: a gateway with no identity does not start.
/// </summary>
public sealed class GatewayTransportOptions
{
    public const string SectionName = "Transport";

    /// <summary>The dashboard's certificate. Anyone may read it: it is what an account trusts.</summary>
    public string? Certificate { get; set; }

    /// <summary>The certificate's key. Nobody outside the gateway's own group may read it.</summary>
    public string? Key { get; set; }

    /// <summary>
    /// The directory of the gateway's own, named <c>scratch</c>, that the Mac keeps the served key in while the
    /// gateway runs. An installed gateway has one; it is emptied at every start.
    /// </summary>
    public string? KeyScratch { get; set; }

    internal ServingSettings ToSettings() => new(Certificate, Key, KeyScratch);
}
