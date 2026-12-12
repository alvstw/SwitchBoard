using System.Xml.Linq;
using SwitchBoard.Installer.Launchd;
using SwitchBoard.Installer.Layout;

namespace SwitchBoard.Installer.Tests;

public sealed class LaunchdJobRendererTests
{
    private static readonly InstallerLayout Layout = new("/private/tmp/SwitchBoard & fixtures");

    [Fact]
    public void DaemonOwnsExactlyTwoLoopbackHttpsListeners()
    {
        var job = Job(LaunchdJobRenderer.RenderDaemonPlist(Layout), "com.switchboard.daemon", "_switchboard",
            Layout.CurrentLinkPath + "/bin/switchboard-daemon");
        Assert.Equal("true", job["KeepAlive"].Name.LocalName);
        var sockets = Dictionary(job["Sockets"]);
        var listener = Assert.Single(sockets);
        Assert.Equal("https", listener.Key);
        Assert.Equal("array", listener.Value.Name.LocalName);
        Assert.Collection(listener.Value.Elements(),
            first => CheckSocket(first, "127.0.0.1", "IPv4"),
            second => CheckSocket(second, "::1", "IPv6"));
    }

    [Fact]
    public void RootRunsWithoutListeners()
    {
        var job = Job(LaunchdJobRenderer.RenderRootDaemonPlist(Layout), "com.switchboard.root", "root",
            Layout.CurrentLinkPath + "/bin/switchboard-root");
        Assert.Equal("true", job["KeepAlive"].Name.LocalName);
        Assert.DoesNotContain("Sockets", job.Keys);
    }

    [Fact]
    public void DetachedUpdaterRunsOnceWithTheVerifiedInstallerAndStagingDirectory()
    {
        var staged = Layout.BaseDir + "/scratch";
        var installer = staged + "/bin/switchboard-installer";
        var job = Job(LaunchdJobRenderer.RenderDetachedUpdaterPlist(Layout, installer, staged),
            "com.switchboard.updater", "root", installer, "upgrade", "--non-interactive", "--source", staged);
        Assert.Equal("false", job["KeepAlive"].Name.LocalName);
        Assert.Equal("true", job["AbandonProcessGroup"].Name.LocalName);
        Assert.DoesNotContain("Sockets", job.Keys);
        Assert.Throws<ArgumentException>(() => LaunchdJobRenderer.RenderDetachedUpdaterPlist(Layout, "relative", staged));
        Assert.Throws<ArgumentException>(() => LaunchdJobRenderer.RenderDetachedUpdaterPlist(Layout, installer, staged + "/../other"));
        Assert.Throws<ArgumentException>(() => LaunchdJobRenderer.RenderDetachedUpdaterPlist(Layout, installer, Layout.RootPrefix + "-other/stage"));
    }

    private static void CheckSocket(XElement element, string address, string family)
    {
        var socket = Dictionary(element);
        Assert.Equal(address, socket["SockNodeName"].Value);
        Assert.Equal("7780", socket["SockServiceName"].Value);
        Assert.Equal(family, socket["SockFamily"].Value);
        Assert.Equal("stream", socket["SockType"].Value);
        Assert.Equal("TCP", socket["SockProtocol"].Value);
        Assert.Equal("true", socket["SockPassive"].Name.LocalName);
    }

    private static Dictionary<string, XElement> Job(string xml, string label, string user, params string[] arguments)
    {
        var plist = XElement.Parse(xml);
        Assert.Equal("plist", plist.Name.LocalName);
        var job = Dictionary(Assert.Single(plist.Elements()));
        Assert.Equal(label, job["Label"].Value);
        Assert.Equal(user, job["UserName"].Value);
        Assert.Equal("true", job["RunAtLoad"].Name.LocalName);
        Assert.Equal("array", job["ProgramArguments"].Name.LocalName);
        Assert.Equal(arguments, job["ProgramArguments"].Elements().Select(item =>
        {
            Assert.Equal("string", item.Name.LocalName);
            return item.Value;
        }));
        return job;
    }

    private static Dictionary<string, XElement> Dictionary(XElement element)
    {
        Assert.Equal("dict", element.Name.LocalName);
        return element.Elements().Chunk(2).ToDictionary(pair =>
        {
            Assert.Equal("key", pair[0].Name.LocalName);
            return pair[0].Value;
        }, pair => pair[1], StringComparer.Ordinal);
    }
}
