using System.Text.RegularExpressions;
using SwitchBoard.CodeGen;

namespace SwitchBoard.Integration.Tests;

/// <summary>
/// The backend and the frontend are two kinds of work that meet at the API and nowhere else, and no concept of
/// one leaks into the other: AGENTS.md, "Backend And Frontend", and guides/frontend.md. These tests hold the
/// leaks that can be read off the source: a name the frontend gives to what it offers, borne by something in
/// the backend, and the dashboard reaching the daemon by any way but its one client.
/// </summary>
public sealed partial class FrontendBackendLineTests
{
    private static readonly string Root = GeneratedPipeline.FindRepositoryRoot(AppContext.BaseDirectory);

    private static readonly string[] Outputs =
    [
        $"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}",
        $"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}",
        $"{Path.DirectorySeparatorChar}node_modules{Path.DirectorySeparatorChar}",
        $"{Path.DirectorySeparatorChar}dist{Path.DirectorySeparatorChar}",
    ];

    [GeneratedRegex(@"^\| \*\*(?<name>[^*|]+)\*\* \|", RegexOptions.Multiline)]
    private static partial Regex NamedInTheGuide();

    private static List<string> Files(string place, params string[] kinds) =>
        [.. Directory.EnumerateFiles(Path.Combine(Root, place), "*", SearchOption.AllDirectories)
            .Where(file => !Outputs.Any(part => file.Contains(part, StringComparison.Ordinal)))
            .Where(file => kinds.Contains(Path.GetExtension(file), StringComparer.Ordinal))];

    /// <summary>The names the frontend gives to what it offers a person, as its guide lists them.</summary>
    private static List<string> FrontendNames()
    {
        var guide = File.ReadAllText(Path.Combine(Root, "guides", "frontend.md"));
        var from = guide.IndexOf("\n## The frontend's names\n", StringComparison.Ordinal);
        Assert.True(from >= 0, "guides/frontend.md has no list of the frontend's names.");

        var until = guide.IndexOf("\n## ", from + 1, StringComparison.Ordinal);
        return [.. NamedInTheGuide().Matches(until < 0 ? guide[from..] : guide[from..until]).Select(match => match.Groups["name"].Value)];
    }

    // The owner: "don't leak concept, eg "ManagedNetwork" is a frontend or doc only concept". A name is looked
    // for however it is written: as words, joined, or with a dash or an underscore between them.
    [Fact]
    public void Nothing_in_the_backend_bears_a_name_the_frontend_gives_to_what_it_offers()
    {
        var names = FrontendNames();
        var sources = new[] { "src", "tools" }.SelectMany(place => Files(place, ".cs", ".csproj", ".json", ".props", ".targets", ".plist", ".sh")).ToList();

        Assert.Contains("Managed Network", names);
        Assert.True(sources.Count > 300, $"Only {sources.Count} backend files were found.");
        Assert.All(names, name =>
        {
            var written = new Regex(string.Join(@"[\s_-]*", name.Split(' ').Select(Regex.Escape)), RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
            Assert.All(sources, file => Assert.False(
                written.IsMatch(File.ReadAllText(file)),
                $"{Path.GetRelativePath(Root, file)} bears '{name}', which is the frontend's name for what it offers. The backend has its own word: guides/frontend.md."));
        });
    }

    // The dashboard uses the daemon's API and nothing else, and one file of it knows that API: its routes and
    // the call that reaches them. A page that named a route or called out by itself would be a second place.
    [Fact]
    public void Only_the_dashboards_client_names_a_route_or_calls_the_daemon()
    {
        var client = Path.Combine(Root, "dashboard", "src", "api.ts");
        var others = Files(Path.Combine("dashboard", "src"), ".ts", ".tsx")
            .Where(file => file != client && !file.EndsWith(".test.ts", StringComparison.Ordinal))
            .ToList();

        Assert.True(File.Exists(client), "The dashboard's client for the API was not found.");
        Assert.True(others.Count > 40, $"Only {others.Count} files of the dashboard were found.");
        Assert.Contains("/v1/", File.ReadAllText(client), StringComparison.Ordinal);
        Assert.All(others, file =>
        {
            var text = File.ReadAllText(file);
            var where = Path.GetRelativePath(Root, file);
            Assert.False(text.Contains("/v1/", StringComparison.Ordinal), $"{where} names a route of the API. Only dashboard/src/api.ts does.");
            Assert.False(Called().IsMatch(text), $"{where} calls out by itself. Only dashboard/src/api.ts reaches the daemon.");
        });
    }

    [GeneratedRegex(@"\b(?:fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon)\s*\(")]
    private static partial Regex Called();
}
