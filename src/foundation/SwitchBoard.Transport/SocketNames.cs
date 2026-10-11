namespace SwitchBoard.Transport;

/// <summary>
/// The names under which a job declares the sockets launchd holds for it. The installer writes them into a
/// job's definition and the program asks launchd by them, so they are in one place.
/// </summary>
public static class SocketNames
{
    /// <summary>The daemon's API.</summary>
    public const string Daemon = "Api";

    /// <summary>The web gateway's, which a browser opens the dashboard on.</summary>
    public const string Dashboard = "Dashboard";
}
