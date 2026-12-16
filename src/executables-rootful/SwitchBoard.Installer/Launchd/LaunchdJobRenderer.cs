using System.Xml.Linq;
using SwitchBoard.Installer.Layout;

namespace SwitchBoard.Installer.Launchd;

public static class LaunchdJobRenderer
{
    public const string RootLabel = "com.switchboard.root";
    public const string DaemonLabel = "com.switchboard.daemon";
    public const string UpdaterLabel = "com.switchboard.updater";

    public static string RenderRootDaemonPlist(InstallerLayout layout) =>
        Render(RootLabel, InstallerLayout.RootUser, [layout.CurrentLinkPath + "/bin/switchboard-root"]);

    // ADR-020: SwitchBoard.Daemon binds 127.0.0.1:7780 and [::1]:7780 directly in Kestrel rather than using
    // launchd socket activation on unprivileged port 7780, keeping production and sandbox bind paths identical.
    public static string RenderDaemonPlist(InstallerLayout layout) =>
        Render(DaemonLabel, InstallerLayout.ServiceUser, [layout.CurrentLinkPath + "/bin/switchboard-daemon"]);

    public static string RenderDetachedUpdaterPlist(InstallerLayout layout, string verifiedInstallerPath,
        string stagedRootScratchDir)
    {
        foreach (var path in new[] { verifiedInstallerPath, stagedRootScratchDir })
        {
            if (!Path.IsPathFullyQualified(path) || Path.GetFullPath(path) != path ||
                !path.StartsWith(layout.RootPrefix + "/", StringComparison.Ordinal))
            {
                throw new ArgumentException("Expected absolute staging paths under the installation root.");
            }
        }

        return Render(UpdaterLabel, InstallerLayout.RootUser,
            [verifiedInstallerPath, "upgrade", "--non-interactive", "--source", stagedRootScratchDir],
            Key("AbandonProcessGroup"), new XElement("true"));
    }

    private static XElement Key(string name) => new("key", name);
    private static XElement Text(string text) => new("string", text);

    private static string Render(string label, string user, string[] arguments, params XElement[] extra)
    {
        var plist = new XElement("plist", new XAttribute("version", "1.0"), new XElement("dict",
            Key("Label"), Text(label), Key("UserName"), Text(user),
            Key("ProgramArguments"), new XElement("array", arguments.Select(Text)),
            Key("KeepAlive"), new XElement(label == UpdaterLabel ? "false" : "true"),
            Key("RunAtLoad"), new XElement("true"), extra));
        return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" +
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n" +
            plist + "\n";
    }
}
