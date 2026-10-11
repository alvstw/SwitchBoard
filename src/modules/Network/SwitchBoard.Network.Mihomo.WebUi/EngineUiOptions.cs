using System.ComponentModel.DataAnnotations;

namespace SwitchBoard.Network.Mihomo.WebUi;

public sealed class EngineUiOptions
{
    public const string SectionName = "EngineUi";

    /// <summary>
    /// Whether this daemon may open a gateway to the engine's web UI at all. Off unless a deployment turns
    /// it on; even then the gateway stays closed until someone with the right permission opens it.
    /// </summary>
    public bool Enabled { get; set; }

    /// <summary>Loopback port the gateway listens on while open. The address itself is not configurable.</summary>
    [Range(1024, 65535)]
    public int Port { get; set; } = 9090;
}
