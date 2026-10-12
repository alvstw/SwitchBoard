using System.Text.RegularExpressions;

namespace SwitchBoard.Integration.Tests;

// This is deliberately a reader for these two files, not YAML in general. No implicit YAML feature, unknown
// key, continuation, or expression is accepted. Adding one means naming its shape and position here first.
internal static class WorkflowReader
{
    public static string Read(string name, string text)
    {
        var parents = new List<(int Indent, string Path)>();
        var steps = new Dictionary<string, int>(StringComparer.Ordinal);
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        var clean = new List<string>();
        var lines = text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n').Select(WithoutComment).ToArray();
        foreach (var (line, comment) in lines)
        {
            clean.Add(line);
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }
            var shape = Match(line, @"\A(?<space> *)(?<item>- )?(?<key>[A-Za-z_][A-Za-z0-9_-]*):(?: (?<value>.+))?\z");
            Assert.True(shape.Success, $"{name}: unsupported workflow line '{line}'.");
            var indent = shape.Groups["space"].Length;
            Assert.True(indent % 2 == 0, $"{name}: unsupported indentation.");
            while (parents.Count > 0 && parents[^1].Indent >= indent)
            {
                parents.RemoveAt(parents.Count - 1);
            }
            var parent = parents.Count == 0 ? string.Empty : parents[^1].Path;
            Assert.True(parents.Count == 0 ? indent == 0 : indent == parents[^1].Indent + 2, $"{name}: unsupported continuation.");
            if (shape.Groups["item"].Success)
            {
                Assert.EndsWith("/steps", parent, StringComparison.Ordinal);
                var index = steps.GetValueOrDefault(parent);
                steps[parent] = index + 1;
                parent += "/" + index;
                parents.Add((indent, parent));
                indent += 2;
            }
            var key = shape.Groups["key"].Value;
            var path = parent.Length == 0 ? key : parent + "/" + key;
            var value = shape.Groups["value"].Value;
            Assert.True(Known(path), $"{name}: unknown workflow key '{path}'.");
            Assert.True(values.TryAdd(path, value), $"{name}: duplicate workflow key '{path}'.");
            if (value.Length == 0)
            {
                Assert.Contains(key, new[] { "on", "workflow_dispatch", "workflow_call", "permissions", "concurrency", "env", "jobs", "test", "build", "publish", "check", "outputs", "steps", "with" });
                parents.Add((indent, path));
                continue;
            }
            // The only quoted scalars in these files are these literal settings. Quoted keys, flow
            // collections, block scalars, anchors, aliases and tags have no accepted shape.
            if (value.StartsWith('"') || value.StartsWith('\''))
            {
                Assert.True(value == "\"true\"" && path.StartsWith("env/DOTNET_", StringComparison.Ordinal)
                    || name == "ci.yml" && path == "jobs/check/steps/1/with/cache-dependency-path" && value == "\"**/packages.lock.json\"", $"{name}: unsupported quoted scalar at '{path}'.");
            }
            else
            {
                var literal = Match(value, @"\$\{\{.*?\}\}").Success
                    ? Regex.Replace(value, @"\$\{\{.*?\}\}", "expression", RegexOptions.None, TimeSpan.FromSeconds(5)) : value;
                Assert.False(Match(literal, @"(?:\A|\s)[&*]|(?:\A|\s)![A-Za-z!]|[\[\]{}|>]|: ").Success, $"{name}: unsupported YAML scalar at '{path}'.");
            }
            if (value.Contains("${", StringComparison.Ordinal) || value.Contains("}}", StringComparison.Ordinal))
            {
                Assert.True(Expressions(name).TryGetValue(path, out var allowed) && allowed == value, $"{name}: expression not allowed at '{path}'.");
            }
            if (key == "uses" && !value.StartsWith("./", StringComparison.Ordinal))
            {
                Assert.True(Match(comment, @"\A v\d+\.\d+\.\d+\z").Success, $"{name}: action has no version beside its commit.");
            }
        }
        foreach (var (path, expression) in Expressions(name))
        {
            Assert.True(values.TryGetValue(path, out var found) && found == expression, $"{name}: expression missing from '{path}'.");
        }
        // Each condition, action, dependency, trigger and permission stands in one named place. Merely
        // recognizing its text elsewhere would let a check be skipped or a job run without its predecessor.
        var conditions = name == "ci.yml" ? new Dictionary<string, string>(StringComparer.Ordinal)
            : new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["jobs/build/steps/5/if"] = "github.ref_type == 'tag'",
                ["jobs/build/steps/6/if"] = "github.ref_type != 'tag'",
                ["jobs/publish/if"] = "github.ref_type == 'tag'",
            };
        Hold(values.Where(pair => pair.Key.EndsWith("/if", StringComparison.Ordinal)), conditions);
        const string checkout = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1";
        const string dotnet = "actions/setup-dotnet@a98b56852c35b8e3190ac28c8c2271da59106c68";
        const string node = "actions/setup-node@949feb2413d6458794dcd2491c4babbbce0c15c1";
        var actions = name == "ci.yml" ? new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["jobs/check/steps/0/uses"] = checkout,
            ["jobs/check/steps/1/uses"] = dotnet,
            ["jobs/check/steps/2/uses"] = node,
        }
            : new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["jobs/test/uses"] = "./.github/workflows/ci.yml",
                ["jobs/build/steps/0/uses"] = checkout,
                ["jobs/build/steps/1/uses"] = dotnet,
                ["jobs/build/steps/2/uses"] = node,
                ["jobs/build/steps/7/uses"] = "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
                ["jobs/publish/steps/0/uses"] = checkout,
                ["jobs/publish/steps/1/uses"] = dotnet,
                ["jobs/publish/steps/2/uses"] = "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333",
            };
        Hold(values.Where(pair => pair.Key.EndsWith("/uses", StringComparison.Ordinal)), actions);
        Hold(values.Where(pair => pair.Key.EndsWith("/needs", StringComparison.Ordinal)), name == "ci.yml" ? []
            : new Dictionary<string, string>(StringComparer.Ordinal) { ["jobs/build/needs"] = "test", ["jobs/publish/needs"] = "build" });
        Hold(values.Where(pair => pair.Key.StartsWith("on/", StringComparison.Ordinal)), name == "ci.yml"
            ? new Dictionary<string, string>(StringComparer.Ordinal) { ["on/workflow_dispatch"] = "", ["on/workflow_call"] = "" }
            : new Dictionary<string, string>(StringComparer.Ordinal) { ["on/workflow_dispatch"] = "" });
        var permissions = new Dictionary<string, string>(StringComparer.Ordinal) { ["permissions"] = "", ["permissions/contents"] = "read" };
        if (name == "release.yml")
        {
            permissions["jobs/publish/permissions"] = "";
            permissions["jobs/publish/permissions/contents"] = "write";
        }
        Hold(values.Where(pair => pair.Key.Split('/').Contains("permissions", StringComparer.Ordinal)), permissions);

        if (name == "release.yml")
        {
            Assert.Equal("bundle", values["jobs/build/steps/5/id"]);
            Assert.Single(values, pair => pair.Key.EndsWith("/id", StringComparison.Ordinal));
            Assert.Equal("dotnet run --no-build --file tools/release.cs -- publish", values["jobs/publish/steps/4/run"]);
        }
        return string.Join('\n', clean);
    }

    private static void Hold(IEnumerable<KeyValuePair<string, string>> found, IReadOnlyDictionary<string, string> expected) =>
        Assert.Equal(expected.OrderBy(pair => pair.Key, StringComparer.Ordinal), found.OrderBy(pair => pair.Key, StringComparer.Ordinal));

    private static bool Known(string path) => Match(path,
        @"\A(?:name|on|on/(?:workflow_dispatch|workflow_call)|permissions|permissions/contents|concurrency|concurrency/(?:group|cancel-in-progress)|env|env/(?:DOTNET_NOLOGO|DOTNET_CLI_TELEMETRY_OPTOUT)|jobs|jobs/(?:check|test|build|publish)(?:/(?:name|uses|needs|runs-on|timeout-minutes|permissions|permissions/contents|if|outputs|outputs/sha256|steps|steps/\d+/(?:name|uses|id|if|run|env|env/(?:GH_TOKEN|SWITCHBOARD_RELEASE_SHA256)|with|with/(?:fetch-depth|persist-credentials|global-json-file|node-version-file|cache|cache-dependency-path|name|path|if-no-files-found|compression-level|retention-days))))?)\z").Success;

    private static IReadOnlyDictionary<string, string> Expressions(string name) => name == "ci.yml"
        ? new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["concurrency/group"] = "ci-${{ github.workflow }}-${{ github.ref }}",
        }
        : new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["concurrency/group"] = "release-${{ github.ref }}",
            ["jobs/build/outputs/sha256"] = "${{ steps.bundle.outputs.sha256 }}",
            ["jobs/build/steps/4/run"] = "dotnet run --file tools/release.cs -- engine --into ${{ runner.temp }}/engine",
            ["jobs/build/steps/5/run"] = "dotnet run --file tools/release.cs -- bundle --keep --engine-binary ${{ runner.temp }}/engine/mihomo",
            ["jobs/build/steps/6/run"] = "dotnet run --file tools/release.cs -- adhoc --engine-binary ${{ runner.temp }}/engine/mihomo",
            ["jobs/publish/steps/4/env/GH_TOKEN"] = "${{ github.token }}",
            ["jobs/publish/steps/4/env/SWITCHBOARD_RELEASE_SHA256"] = "${{ needs.build.outputs.sha256 }}",
        };

    private static Match Match(string text, string pattern) => Regex.Match(text, pattern, RegexOptions.None, TimeSpan.FromSeconds(5));

    private static (string Code, string Comment) WithoutComment(string text)
    {
        var scalarAt = text.IndexOf(": ", StringComparison.Ordinal);
        scalarAt = scalarAt < 0 ? -1 : scalarAt + 2;
        char quote = '\0';
        for (var index = 0; index < text.Length; index++)
        {
            var character = text[index];
            if (quote == '\0' && character == '#' && (index == 0 || text[index - 1] == ' '))
            {
                return (text[..index].TrimEnd(), text[(index + 1)..]);
            }
            if (character is '\'' or '"')
            {
                if (quote == '\0' && index == scalarAt)
                {
                    quote = character;
                }
                else if (quote == character)
                {
                    quote = '\0';
                }
            }
        }
        return (text.TrimEnd(), string.Empty);
    }
}
