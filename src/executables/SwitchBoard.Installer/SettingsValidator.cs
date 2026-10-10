using System.Text.RegularExpressions;

namespace SwitchBoard.Installer;

/// <summary>Checks that the settings are shaped so they can be written into root-owned files without surprises.</summary>
public static partial class SettingsValidator
{
    // SECURITY INVARIANT: every setting ends up inside a launchd job definition or a shell script that root
    // owns. Only plain characters are accepted, so no setting can add a key, a quote, or a command to either.
    [GeneratedRegex(@"^/[A-Za-z0-9 ._/\-]+$")]
    private static partial Regex PlainAbsolutePath();

    [GeneratedRegex(@"^[A-Za-z0-9]+(\.[A-Za-z0-9\-]+)*$")]
    private static partial Regex PlainLabel();

    [GeneratedRegex(@"^_[a-z][a-z0-9_]{1,30}$")]
    private static partial Regex RoleAccountName();

    private const int LongestSocketPath = 103;

    public static IReadOnlyList<string> Validate(InstallSettings settings)
    {
        var problems = new List<string>();

        foreach (var (name, path) in new[]
        {
            ("prefix", settings.Prefix), ("launchd directory", settings.LaunchDaemonsDirectory), ("log directory", settings.LogDirectory),
            ("wrapper path", settings.WrapperPath), ("dotnet root", settings.DotnetRoot),
        })
        {
            if (!PlainAbsolutePath().IsMatch(path) || path.Contains("/../", StringComparison.Ordinal) || path.EndsWith('/'))
            {
                problems.Add($"The {name} '{path}' must be a plain absolute path.");
            }
        }

        // The system refuses a Unix socket whose path does not fit its address structure.
        var socket = new Layout(settings).EngineSocket;
        if (System.Text.Encoding.UTF8.GetByteCount(socket) > LongestSocketPath)
        {
            problems.Add($"The prefix is too long: the engine's socket would be at a path of more than {LongestSocketPath} bytes.");
        }

        if (!PlainLabel().IsMatch(settings.LabelPrefix))
        {
            problems.Add($"The label prefix '{settings.LabelPrefix}' must be dot-separated words.");
        }

        foreach (var (name, account) in new[] { ("service account", settings.ServiceAccount), ("web account", settings.WebAccount) })
        {
            if (!RoleAccountName().IsMatch(account))
            {
                problems.Add($"The {name} '{account}' must start with an underscore and be a plain lowercase name.");
            }

            if (account is "_root" or "_www" or "_unknown" or "_nobody")
            {
                problems.Add($"The {name} '{account}' is an existing system account.");
            }
        }

        // What a browser talks to must not be able to reach what the daemon can.
        if (settings.WebAccount == settings.ServiceAccount)
        {
            problems.Add("The web account must be a different account from the service account.");
        }

        var ports = new[] { ("API port", settings.ApiPort), ("engine UI port", settings.EngineUiPort), ("web port", settings.WebPort) };
        foreach (var (name, port) in ports)
        {
            if (port is < 1024 or > 65535)
            {
                problems.Add($"The {name} {port} must be between 1024 and 65535.");
            }
        }

        if (ports.Select(port => port.Item2).Distinct().Count() != ports.Length)
        {
            problems.Add("The API port, the engine UI port, and the web port must all differ.");
        }

        return problems;
    }
}
