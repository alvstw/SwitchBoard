using System.Text.RegularExpressions;

namespace SwitchBoard.Architecture.Tests;

// SECURITY INVARIANT: INV-DDD-BOUNDARIES
// Foundation, Contracts, Abstractions, Domain, Internal, Application, CLI and domain design specs stay free
// of engine, OS and persistence vocabulary. All source projects prohibit suppressions and ambient clocks.
public sealed partial class ContextLeakBoundaryTests
{
    private static readonly string[] ContextFreeProjects =
    [
        "src-next/foundation/SwitchBoard.Kernel",
        "src-next/foundation/SwitchBoard.Transport",
        "src-next/foundation/SwitchBoard.Release",
        "src-next/executables/SwitchBoard.Cli",
        "src-next/platform/SwitchBoard.Platform.Contracts",
        "src-next/platform/SwitchBoard.Platform.Abstractions",
        "src-next/platform/SwitchBoard.Platform.Domain",
        "src-next/platform/SwitchBoard.Platform.Internal",
        "src-next/platform/SwitchBoard.Platform.Application",
        "src-next/modules/Network/SwitchBoard.Network.Contracts",
        "src-next/modules/Network/SwitchBoard.Network.Abstractions",
        "src-next/modules/Network/SwitchBoard.Network.Domain",
        "src-next/modules/Network/SwitchBoard.Network.Internal",
        "src-next/modules/Network/SwitchBoard.Network.Application",
        "src-next/modules/Machine/SwitchBoard.Machine.Contracts",
        "src-next/modules/Machine/SwitchBoard.Machine.Abstractions",
        "src-next/modules/Machine/SwitchBoard.Machine.Domain",
        "src-next/modules/Machine/SwitchBoard.Machine.Internal",
        "src-next/modules/Machine/SwitchBoard.Machine.Application",
    ];

    private static readonly string[] DomainDesignDocs =
    [
        "local/design/requirements.md",
        "local/design/domain-model.md",
        "local/design/canonical-config-spec.md",
        "local/design/fsm-spec.md",
    ];

    private static readonly string[] ForbiddenSamples =
    [
        "mihomo",
        "MihomoClient",
        "yaml",
        "mixed-port",
        "MixedPort",
        "fake-ip",
        "FakeIp",
        "gvisor",
        "sing-tun",
        "sqlite",
        "launchd",
        "utun",
        "SCDynamicStore",
        "SCPreferences",
        "PF_ROUTE",
        "sysctl",
        "Libinfo",
    ];

    private static readonly string[] CleanDomainSamples =
    [
        "ProxyPort",
        "SyntheticIpPool",
        "GuardTunnel",
        "EngineLifecycleFsm",
        "NetworkConfiguration",
    ];

    internal static string FindRepositoryRoot()
    {
        var current = new DirectoryInfo(AppContext.BaseDirectory);
        while (current is not null)
        {
            if (File.Exists(Path.Combine(current.FullName, "SwitchBoard.Next.slnx")))
            {
                return current.FullName;
            }

            current = current.Parent;
        }

        throw new InvalidOperationException(
            $"Could not locate repository root containing 'SwitchBoard.Next.slnx' upward from '{AppContext.BaseDirectory}'.");
    }

    internal static IEnumerable<string> EnumerateFilesExcludingBuildOutput(string rootDirectory, string searchPattern)
    {
        var binSegment = $"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}";
        var objSegment = $"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}";

        return Directory
            .EnumerateFiles(rootDirectory, searchPattern, SearchOption.AllDirectories)
            .Where(path =>
                !path.Contains(binSegment, StringComparison.Ordinal)
                && !path.Contains(objSegment, StringComparison.Ordinal))
            .Order(StringComparer.Ordinal);
    }

    [Fact]
    public void ForbiddenTokenRegex_MatchesAllForbiddenTokensAndAllowsDomainTerms()
    {
        foreach (var token in ForbiddenSamples)
        {
            Assert.True(
                ForbiddenTokenRegex().IsMatch(token),
                $"Expected forbidden token regex to match '{token}'.");
            Assert.True(
                ForbiddenTokenRegex().IsMatch(token.ToUpperInvariant()),
                $"Expected forbidden token regex to match '{token}' case-insensitively.");
        }

        foreach (var clean in CleanDomainSamples)
        {
            Assert.False(
                ForbiddenTokenRegex().IsMatch(clean),
                $"Expected forbidden token regex not to match domain term '{clean}'.");
        }
    }

    [Fact]
    public void ContextFreeProjects_ContainZeroForbiddenTechnologyTokens()
    {
        var root = FindRepositoryRoot();
        var violations = new List<string>();
        var scannedFileCount = 0;

        foreach (var relativeProjectDir in ContextFreeProjects)
        {
            var projectDir = Path.Combine(root, relativeProjectDir);
            Assert.True(Directory.Exists(projectDir), $"Expected project directory '{relativeProjectDir}' to exist.");

            var files = EnumerateFilesExcludingBuildOutput(projectDir, "*.cs").ToList();
            Assert.NotEmpty(files);
            scannedFileCount += files.Count;

            foreach (var file in files)
            {
                var content = File.ReadAllText(file);
                var relativePath = Path.GetRelativePath(root, file).Replace(Path.DirectorySeparatorChar, '/');

                foreach (Match match in ForbiddenTokenRegex().Matches(content))
                {
                    var line = CountLineNumber(content, match.Index);
                    violations.Add($"{relativePath}:{line}: forbidden token '{match.Value}'");
                }
            }
        }

        Assert.True(scannedFileCount >= ContextFreeProjects.Length);
        Assert.Empty(violations);
    }

    [LocalDesignDocsFact]
    public void DomainDesignDocs_ContainZeroForbiddenTechnologyTokens()
    {
        var root = FindRepositoryRoot();
        var violations = new List<string>();

        foreach (var relativeDocPath in DomainDesignDocs)
        {
            var fullPath = Path.Combine(root, relativeDocPath);
            Assert.True(File.Exists(fullPath), $"Expected domain design document '{relativeDocPath}' to exist.");

            var rawContent = File.ReadAllText(fullPath);
            var scrubbedContent = AdapterDocPointerRegex().Replace(rawContent, string.Empty);

            foreach (Match match in ForbiddenTokenRegex().Matches(scrubbedContent))
            {
                var line = CountLineNumber(scrubbedContent, match.Index);
                violations.Add($"{relativeDocPath}:{line}: forbidden token '{match.Value}'");
            }
        }

        Assert.Empty(violations);
    }

    [Fact]
    public void SrcNext_ContainsZeroWarningSuppressions()
    {
        var root = FindRepositoryRoot();
        var srcNextDir = Path.Combine(root, "src-next");
        Assert.True(Directory.Exists(srcNextDir), "Expected 'src-next' directory to exist.");

        var files = EnumerateFilesExcludingBuildOutput(srcNextDir, "*.cs")
            .Concat(EnumerateFilesExcludingBuildOutput(srcNextDir, "*.csproj"))
            .Concat(EnumerateFilesExcludingBuildOutput(srcNextDir, "*.props"))
            .Concat(EnumerateFilesExcludingBuildOutput(srcNextDir, "*.targets"))
            .ToList();
        Assert.NotEmpty(files);

        var violations = new List<string>();
        foreach (var file in files)
        {
            var content = File.ReadAllText(file);
            var relativePath = Path.GetRelativePath(root, file).Replace(Path.DirectorySeparatorChar, '/');

            foreach (Match match in WarningSuppressionRegex().Matches(content))
            {
                var line = CountLineNumber(content, match.Index);
                violations.Add($"{relativePath}:{line}: warning suppression '{match.Value}'");
            }
        }

        Assert.Empty(violations);
    }

    [Fact]
    public void SrcNext_ContainsZeroAmbientClockCalls()
    {
        var root = FindRepositoryRoot();
        var srcNextDir = Path.Combine(root, "src-next");
        Assert.True(Directory.Exists(srcNextDir), "Expected 'src-next' directory to exist.");

        var files = EnumerateFilesExcludingBuildOutput(srcNextDir, "*.cs").ToList();
        Assert.NotEmpty(files);

        var violations = new List<string>();
        foreach (var file in files)
        {
            var content = File.ReadAllText(file);
            var relativePath = Path.GetRelativePath(root, file).Replace(Path.DirectorySeparatorChar, '/');

            foreach (Match match in AmbientClockRegex().Matches(content))
            {
                var line = CountLineNumber(content, match.Index);
                violations.Add($"{relativePath}:{line}: ambient clock call '{match.Value}'");
            }
        }

        Assert.Empty(violations);
    }

    private static int CountLineNumber(string content, int index)
    {
        var line = 1;
        for (var i = 0; i < index && i < content.Length; i++)
        {
            if (content[i] == '\n')
            {
                line++;
            }
        }

        return line;
    }

    [GeneratedRegex(
        @"(?:\b(?:yaml|MixedPort|FakeIp|gvisor|sqlite|launchd|utun|SCDynamicStore|SCPreferences|PF_ROUTE|sysctl|Libinfo)\b|mihomo|mixed-port|fake-ip|sing-tun)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ForbiddenTokenRegex();

    [GeneratedRegex(@"(?:local/design/)?adapters/[a-zA-Z0-9._-]+\.md", RegexOptions.CultureInvariant)]
    private static partial Regex AdapterDocPointerRegex();

    [GeneratedRegex(@"#\s*pragma\s+warning\s+disable|\b(?:Unconditional)?SuppressMessage(?:Attribute)?\b|<NoWarn\b", RegexOptions.CultureInvariant)]
    private static partial Regex WarningSuppressionRegex();

    [GeneratedRegex(@"\b(?:DateTimeOffset|DateTime)\s*\.\s*(?:UtcNow|Now)\b", RegexOptions.CultureInvariant)]
    private static partial Regex AmbientClockRegex();
}

[AttributeUsage(AttributeTargets.Method)]
internal sealed class LocalDesignDocsFactAttribute : FactAttribute
{
    public LocalDesignDocsFactAttribute()
    {
        var designDir = Path.Combine(ContextLeakBoundaryTests.FindRepositoryRoot(), "local", "design");
        if (!Directory.Exists(designDir))
        {
            Skip = "NOT CHECKED: Git-ignored local/design directory is absent in this checkout.";
        }
    }
}
