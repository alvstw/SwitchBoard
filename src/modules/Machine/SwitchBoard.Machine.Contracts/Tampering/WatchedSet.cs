namespace SwitchBoard.Machine.Contracts.Tampering;

/// <summary>
/// One kind of persistent thing on this Mac that an intruder, or a careless installer, writes to, and that the
/// baseline holds as the owner approved it. Values are stored and answered; never renumber them.
/// </summary>
public enum WatchedSet
{
    /// <summary>The system's launch daemons and agents: what macOS starts by itself, and as whom.</summary>
    LaunchItems = 1,

    /// <summary>System extensions: code that runs beside the kernel, a network filter among them.</summary>
    SystemExtensions = 2,

    /// <summary>The certificates trusted in the administrator's and the system's domains.</summary>
    TrustedCertificates = 3,

    /// <summary>The system proxy and its automatic configuration.</summary>
    SystemProxy = 4,

    /// <summary>How names are resolved: the resolver's configuration, <c>/etc/hosts</c>, and <c>/etc/resolver</c>.</summary>
    NameResolution = 5,

    /// <summary>The rights macOS asks before it gives a privilege, and the plugins of the login window.</summary>
    Authorization = 6,

    /// <summary>How an account proves itself: the modules of <c>/etc/pam.d</c>, and <c>/etc/sudoers</c>.</summary>
    Authentication = 7,

    /// <summary>The management profiles this Mac has been given.</summary>
    ManagementProfiles = 8,
}
