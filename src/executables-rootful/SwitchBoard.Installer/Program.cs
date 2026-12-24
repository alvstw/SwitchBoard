using System.ComponentModel;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using SwitchBoard.Installer.Fsm;
using SwitchBoard.Installer.Layout;
using SwitchBoard.Installer.Operations;
using SwitchBoard.Installer.System;
using SwitchBoard.Kernel;
using SwitchBoard.Release;

namespace SwitchBoard.Installer;

internal static class Program
{
    private const string Usage = """
        switchboard-installer [--sandbox-root DIR] COMMAND
          plan [install|upgrade|repair|rollback|uninstall]
          install [PATH] [--source PATH] [--operator USER]... [--trust-system-ca]
          upgrade [PATH] [--source PATH] [--trust-system-ca] [--reset-engine-binary] [--non-interactive]
          repair [--trust-system-ca] | rollback | uninstall
          ops list | ops add USER | ops remove USER
          engine set-binary PATH --sha256 HEX | engine reset-binary
          update-policy show
          update-policy set --channel Stable|Beta|Alpha --mode Disabled|NotifyOnly|DownloadAndNotify|AutoApply
                            [--feed-url URL | --clear-feed-url]
          --help | --version

        PATH may be a signed release .zip archive or an unpacked bundle directory.
        When omitted on live install or upgrade, switchboard-installer uses its own bundle directory if present.
        Otherwise run 'switchboard upgrade' as your normal user, or pass PATH explicitly.
        When --operator is omitted on a live install, SUDO_USER and the active macOS desktop user are authorized.
        System trust is opt-in (--trust-system-ca); otherwise 'switchboard ui' sets up per-user browser trust.
        A sandbox without a release path uses inert files. Plan makes no changes.
        """;

    private static int Main(string[] args)
    {
        if (args is [] or ["--help"] or ["-h"])
        {
            Console.WriteLine(Usage);
            return 0;
        }

        if (args is ["--version"])
        {
            Console.WriteLine(typeof(Program).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
                ?? typeof(Program).Assembly.GetName().Version?.ToString());
            return 0;
        }

        try
        {
            return Run(args);
        }
        catch (ArgumentException)
        {
            Console.Error.WriteLine("Invalid arguments. See switchboard-installer --help.");
            return 2;
        }
        catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException or InstallerFailure)
        {
            Console.Error.WriteLine("Cannot read the installation paths.");
            return 1;
        }
    }

    internal static int Run(string[] args, Func<string?, ISystem>? systemFactory = null, string? baseDirectory = null)
    {
        var words = new List<string>();
        var flags = new Dictionary<string, string>(StringComparer.Ordinal);
        var operators = new List<string>();
        for (var i = 0; i < args.Length; i++)
        {
            var name = args[i];
            if (!name.StartsWith('-'))
            {
                words.Add(name);
                continue;
            }

            var value = name switch
            {
                "--trust-system-ca" or "--reset-engine-binary" or "--non-interactive" or "--clear-feed-url" => "true",
                "--operator" or "--sandbox-root" or "--source" or "--sha256" or "--channel" or
                    "--mode" or "--release-version" or "--feed-url" when ++i < args.Length => args[i],
                _ => throw new ArgumentException(),
            };
            if (string.IsNullOrWhiteSpace(value) || value.StartsWith('-'))
            {
                throw new ArgumentException();
            }

            if (name == "--operator")
            {
                operators.Add(value);
            }
            else if (!flags.TryAdd(name, value))
            {
                throw new ArgumentException();
            }
        }

        var hasSandbox = flags.Remove("--sandbox-root", out var root);
        ISystem system = systemFactory is not null
            ? systemFactory(hasSandbox ? root : null)
            : hasSandbox ? new SandboxSystem(root!) : new MacSystem();
        var plan = words.FirstOrDefault() == "plan";
        if (plan)
        {
            words.RemoveAt(0);
            if (words.Count == 0)
            {
                words.Add("install");
            }
        }

        var command = words.Count >= 1 ? words[0] : "";
        var release = command is "install" or "upgrade";
        string? positionalSource = null;
        if (!plan && release && words.Count == 2)
        {
            positionalSource = words[1];
            words.RemoveAt(1);
        }

        if (operators.Count > 0 && command != "install")
        {
            throw new ArgumentException();
        }

        var flagSource = release ? Take("--source") : null;
        if (positionalSource is not null && flagSource is not null)
        {
            throw new ArgumentException();
        }

        var sourcePath = positionalSource ?? flagSource;
        var options = new InstallerOptions(
            sourcePath,
            release && system.IsSandbox ? Take("--release-version") : null,
            (release || command == "repair") && flags.Remove("--trust-system-ca"),
            command == "upgrade" && flags.Remove("--reset-engine-binary"),
            flags.Remove("--non-interactive"),
            command == "install"
                ? InstallOperators(operators, system.IsSandbox, Environment.GetEnvironmentVariable("SUDO_USER"), system.GetConsoleUser())
                : null);

        var pin = words is ["engine", "set-binary", _] ? Take("--sha256") : null;
        var setPolicy = words is ["update-policy", "set"];
        var channel = setPolicy ? Take("--channel") : null;
        var mode = setPolicy ? Take("--mode") : null;
        var feed = setPolicy ? Take("--feed-url") : null;
        var clearFeed = setPolicy && flags.Remove("--clear-feed-url");
        if (flags.Count != 0 || clearFeed && feed is not null)
        {
            throw new ArgumentException();
        }

        if (words.Count == 1 &&
            MissingLiveSourceMessage(command, system.IsSandbox, plan, sourcePath, system.IsExternalRegularFile,
                baseDirectory ?? AppContext.BaseDirectory) is { } missingSource)
        {
            Console.Error.WriteLine(missingSource);
            return 2;
        }

        var installer = new InstallerOrchestrator(system, TimeProvider.System);
        if (plan)
        {
            if (words.Count != 1)
            {
                throw new ArgumentException();
            }

            return Show(installer.Plan(Parse<InstallOperation>(command), options), text => text);
        }

        return words switch
        {
            ["install"] => FinishWithSummary(() => installer.Install(options), () => installer.FormatInstallSummary(options)),
            ["upgrade"] => FinishWithSummary(() => installer.Upgrade(options), () => installer.FormatUpgradeSummary(options)),
            ["repair"] => Finish(installer.Repair(options)),
            ["rollback"] => Finish(installer.Rollback(options)),
            ["uninstall"] => Finish(installer.Uninstall(options), InstallerOrchestrator.Preserved),
            ["ops", "list"] => Show(installer.OpsList(), names => string.Join(Environment.NewLine, names)),
            ["ops", "add", var user] => Finish(installer.OpsAdd(user)),
            ["ops", "remove", var user] => Finish(installer.OpsRemove(user)),
            ["engine", "set-binary", var path] when pin is not null => Finish(installer.EngineSetBinary(path, pin)),
            ["engine", "reset-binary"] => Finish(installer.EngineResetBinary()),
            ["update-policy"] or ["update-policy", "show"] =>
                Show(installer.UpdatePolicyShow(), policy => policy.FeedBaseUrl is { } url
                    ? $"{policy.Channel} {policy.Mode} {url}" : $"{policy.Channel} {policy.Mode}"),
            ["update-policy", "set"] => Finish(installer.UpdatePolicySet(Parse<ReleaseChannel>(channel),
                Parse<UpdateMode>(mode), feed, clearFeed)),
            _ => throw new ArgumentException(),
        };

        string? Take(string name) => flags.Remove(name, out var value) ? value : null;
    }

    private static int FinishWithSummary(Func<UnitResult> action, Func<string> formatSummary)
    {
        var result = action();
        if (result.IsFailure)
        {
            return Finish(result);
        }

        string? summary = null;
        try
        {
            summary = formatSummary();
        }
        catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException or
            InstallerFailure or JsonException or Win32Exception or OperationCanceledException or
            TimeoutException or InvalidOperationException or ArgumentException or CryptographicException)
        {
            // Never turn a committed install or upgrade into a non-zero exit because of summary display readback.
        }

        return Finish(result, string.IsNullOrEmpty(summary) ? null : summary);
    }

    internal static string? MissingLiveSourceMessage(
        string command,
        bool isSandbox,
        bool isPlan,
        string? sourcePath,
        Func<string, bool> isRegularFile,
        string baseDirectory)
    {
        if (isSandbox || isPlan || sourcePath is not null || command is not ("install" or "upgrade"))
        {
            return null;
        }

        return ReleaseStaging.HasDefaultBundleManifest(isRegularFile, baseDirectory)
            ? null
            : ReleaseStaging.MissingSourceMessage(isUpgrade: command == "upgrade");
    }

    internal static IReadOnlyList<string> InstallOperators(
        IReadOnlyList<string> operators,
        bool isSandbox,
        string? sudoUser,
        string? consoleUser = null)
    {
        if (operators.Count > 0 || isSandbox)
        {
            return operators;
        }

        var detected = new List<string>(2);
        AddCandidate(detected, sudoUser);
        AddCandidate(detected, consoleUser);
        return detected;

        static void AddCandidate(List<string> list, string? user)
        {
            if (!string.IsNullOrWhiteSpace(user) &&
                !string.Equals(user, InstallerLayout.RootUser, StringComparison.Ordinal) &&
                !list.Contains(user, StringComparer.Ordinal))
            {
                list.Add(user);
            }
        }
    }

    private static T Parse<T>(string? text) where T : struct, Enum =>
        Enum.TryParse<T>(text, true, out var value) && Enum.IsDefined(value) &&
        string.Equals(text, value.ToString(), StringComparison.OrdinalIgnoreCase) ? value : throw new ArgumentException();

    private static int Show<T>(Result<T> result, Func<T, string> render) =>
        result.TryGetValue(out var value) ? Finish(UnitResult.Success(), render(value)) : Finish(result.Error);

    private static int Finish(UnitResult result, string? output = null)
    {
        if (result.TryGetError(out var error))
        {
            Console.Error.WriteLine($"{error.Code}: {error.Message}");
            return 1;
        }

        if (output is not null)
        {
            Console.WriteLine(output);
        }

        return 0;
    }
}
