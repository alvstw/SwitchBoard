using Microsoft.Extensions.Options;
using SwitchBoard.Network.Internal.Connectivity;

namespace SwitchBoard.Network.MacOS.Tests;

/// <summary>The monitor's settings as a test lays them out.</summary>
internal static class Watching
{
    /// <summary>The shortest deadline a page can be given, so that a test of the deadline takes a second.</summary>
    public static readonly TimeSpan Deadline = TimeSpan.FromSeconds(MonitorOptions.LowestDeadlineSeconds);

    /// <summary>
    /// Settings whose pages are these and no others. With none named the agreed pages would be used, which are
    /// real sites, so a test names its pages, and every one that a request could be sent to is on loopback.
    /// </summary>
    public static IOptions<MonitorOptions> Pages(params string[] pages)
    {
        if (pages.Length == 0 || pages.Any(page => Uri.TryCreate(page, UriKind.Absolute, out var address) && !address.IsLoopback))
        {
            throw new ArgumentException("A test asks for pages on loopback only.", nameof(pages));
        }

        var watch = new MonitorOptions { PageDeadlineSeconds = MonitorOptions.LowestDeadlineSeconds };
        foreach (var page in pages)
        {
            watch.Pages.Add(page);
        }

        return Options.Create(watch);
    }
}
