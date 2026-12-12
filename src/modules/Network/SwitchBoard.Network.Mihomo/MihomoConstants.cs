namespace SwitchBoard.Network.Mihomo;

/// <summary>
/// Authoritative filesystem path constants shared across the <c>mihomo</c> engine adapter.
/// </summary>
public static class MihomoConstants
{
    /// <summary>
    /// Root-owned fixed directory holding verified local provider files projected strictly as <c>type: file</c>.
    /// </summary>
    public const string DefaultProviderRootPath = "/Library/Application Support/SwitchBoard/engine/providers";

    public const string ProxyProviderSubdirectory = "proxy";

    public const string RuleProviderSubdirectory = "rule";

    /// <summary>
    /// Root-only Unix domain socket path for the <c>mihomo</c> controller inside the <c>0700 root:wheel</c> runtime directory.
    /// </summary>
    public const string EngineSocketPath = "/Library/Application Support/SwitchBoard/run/engine/mihomo.sock";
}
