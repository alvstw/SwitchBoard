namespace SwitchBoard.Network.Contracts.Connectivity;

/// <summary>
/// The limits on what is kept and answered of this Mac's routes. All of it is held in memory and nowhere else,
/// and every piece of it has a size.
/// </summary>
public static class RouteConsts
{
    /// <summary>How often this Mac's routes are read, in seconds. A route that a lease brings arrives when nobody is looking.</summary>
    public const int ReadEverySeconds = 30;

    /// <summary>The most changes that are kept. A newer one pushes the oldest out.</summary>
    public const int MostChanges = 200;

    /// <summary>
    /// The most networks whose gateway is remembered. A Mac that moves sees a few in a day; beyond this the one
    /// seen longest ago is forgotten, and is seen for the first time when it is met again.
    /// </summary>
    public const int MostNetworksRemembered = 64;

    /// <summary>The most routes one finding names. Beyond it the finding says how many more there are.</summary>
    public const int MostRoutesListed = 20;

    /// <summary>The most routes that are taken from the table. A table with more is cut, and says so.</summary>
    public const int MostRoutes = 4096;

    /// <summary>The longest name of an interface. macOS allows no longer one.</summary>
    public const int MaxInterfaceNameLength = 15;
}
