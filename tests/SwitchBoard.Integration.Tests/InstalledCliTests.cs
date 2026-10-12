using System.CommandLine;
using System.CommandLine.Help;
using System.Diagnostics;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SwitchBoard.Cli;
using SwitchBoard.Cli.MacOS;
using SwitchBoard.CodeGen;
using SwitchBoard.Composition;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Platform.Abstractions.Storage;
using SwitchBoard.Platform.Persistence;
using SwitchBoard.Platform.Persistence.Storage;

namespace SwitchBoard.Integration.Tests;

/// <summary>The installed CLI's second lock, tried without a wrapper, on paths of the test's own.</summary>
public sealed class InstalledCliTests : IDisposable
{
    private const string StartupVariable = "SWITCHBOARD_CLI_STARTUP";
    private string? _controller;
    private TimeSpan? _processDeadline;
    private readonly string _directory = Directory.CreateTempSubdirectory("switchboard-installed-cli-").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private static Func<string, string?> EnvironmentFor(string? startup) => name => name == StartupVariable ? startup : null;

    private async Task<(int ExitCode, string Output, string Error)> RunAsync(string? startup, params string[] words)
    {
        var root = GeneratedPipeline.FindRepositoryRoot(AppContext.BaseDirectory);
        var built = new DirectoryInfo(AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar));
        var program = Path.Combine(root, "src", "executables", "SwitchBoard.Cli", "bin", built.Parent!.Name, built.Name, "switchboard.dll");
        var start = new ProcessStartInfo("dotnet")
        {
            WorkingDirectory = _directory,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        start.ArgumentList.Add(program);
        foreach (var word in words)
        {
            start.ArgumentList.Add(word);
        }

        // Even a failing version of this test must only find directories made up for it. No process here
        // names an installed program, an installed store, or a controller on this Mac.
        start.Environment.Remove(StartupVariable);
        if (startup is not null)
        {
            start.Environment[StartupVariable] = startup;
        }

        start.Environment.Remove("SUDO_USER");
        start.Environment["HOME"] = Path.Combine(_directory, "home");
        start.Environment["XDG_DATA_HOME"] = Path.Combine(_directory, "application-data");
        start.Environment["SWITCHBOARD_DATA_DIR"] = Path.Combine(_directory, "fallback-store");
        start.Environment["Storage__Available"] = "true";
        start.Environment["Storage__DataDirectory"] = Path.Combine(_directory, "configured-store");
        start.Environment["Mihomo__Controller"] = _controller ?? $"unix:{_directory}/no-controller.sock";
        start.Environment["DOTNET_EnableDiagnostics"] = "0";
        using var process = Process.Start(start) ?? throw new InvalidOperationException("The test's CLI did not start.");
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        if (_processDeadline is { } deadline)
        {
            using var limit = new CancellationTokenSource(deadline);
            try
            {
                await process.WaitForExitAsync(limit.Token);
            }
            catch (OperationCanceledException)
            {
                process.Kill(entireProcessTree: true);
                await process.WaitForExitAsync();
                Assert.Fail("The command opened the response-file FIFO instead of treating @ as a word.");
            }
        }
        else
        {
            await process.WaitForExitAsync();
        }
        return (process.ExitCode, await output, await error);
    }

    [Fact]
    public void The_root_explains_when_an_installed_word_asks_for_a_password() => Assert.Equal(
        "SwitchBoard's command. On an installed Mac, a word that reads or changes what SwitchBoard keeps asks for an administrator's password.",
        SwitchBoardCli.CreateRootCommand().Description);

    [Theory]
    [InlineData(null)]
    [InlineData("NoStore")]
    [InlineData("InstalledStore")]
    public async Task The_bare_command_shows_help_and_succeeds(string? startup)
    {
        var (exitCode, output, error) = await RunAsync(startup);

        Assert.Equal(0, exitCode);
        Assert.Empty(error);
        Assert.Contains("Usage:", output, StringComparison.Ordinal);
        Assert.Contains("SwitchBoard's command. On an installed Mac, a word that reads or changes what SwitchBoard keeps asks for an administrator's password.", output.ReplaceLineEndings(" ").Replace("  ", " ", StringComparison.Ordinal), StringComparison.Ordinal);
        Assert.Empty(Directory.EnumerateFileSystemEntries(_directory));
    }

    [Theory]
    [InlineData(null, false)]
    [InlineData(null, true)]
    [InlineData("NoStore", false)]
    [InlineData("NoStore", true)]
    [InlineData("InstalledStore", false)]
    [InlineData("InstalledStore", true)]
    public async Task The_removed_database_words_are_unknown_in_every_startup_state_and_make_nothing(string? startup, bool migrate)
    {
        var result = await RunAsync(startup, migrate ? ["platform", "db", "migrate"] : ["platform", "db"]);

        Assert.NotEqual(0, result.ExitCode);
        Assert.Contains("Unrecognized command or argument 'db'.", result.Error, StringComparison.Ordinal);
        if (migrate)
        {
            Assert.Contains("Unrecognized command or argument 'migrate'.", result.Error, StringComparison.Ordinal);
        }

        Assert.Empty(Directory.EnumerateFileSystemEntries(_directory));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("NoStore")]
    [InlineData("InstalledStore")]
    public async Task Platform_help_names_only_the_words_that_remain(string? startup)
    {
        var root = SwitchBoardCli.CreateRootCommand(new UntouchedAccount(), TimeProvider.System, EnvironmentFor(startup));
        var platform = root.Subcommands.Single(command => command.Name == "platform");
        Assert.Equal("Access, the audit trail, and the dashboard's certificate.", platform.Description);
        Assert.DoesNotContain(platform.Subcommands, command => command.Name == "db");

        var result = await RunAsync(startup, "platform", "--help");

        Assert.Equal(0, result.ExitCode);
        Assert.Empty(result.Error);
        Assert.Contains("Usage:", result.Output, StringComparison.Ordinal);
        Assert.DoesNotMatch(@"(?m)^\s+db(?:\s|$)", result.Output);
        Assert.Contains("access", result.Output, StringComparison.Ordinal);
        Assert.Contains("audit", result.Output, StringComparison.Ordinal);
        Assert.Contains("dashboard", result.Output, StringComparison.Ordinal);
        Assert.Empty(Directory.EnumerateFileSystemEntries(_directory));
    }

    [Theory]
    [InlineData("--help")]
    [InlineData("-h")]
    [InlineData("-?")]
    public async Task Caller_help_alongside_a_store_option_still_shows_help_and_acts_on_nothing(string help)
    {
        var result = await RunAsync("NoStore", "--data-dir", Path.Combine(_directory, "named-store"), "platform", "access", "token", "list", help);

        Assert.Equal(0, result.ExitCode);
        Assert.Empty(result.Error);
        Assert.Contains("Usage:", result.Output, StringComparison.Ordinal);
        Assert.DoesNotContain("--data-dir", result.Output, StringComparison.Ordinal);
        Assert.Empty(Directory.EnumerateFileSystemEntries(_directory));
    }

    [Theory]
    [InlineData("NoStore")]
    [InlineData("InstalledStore")]
    public async Task An_installed_command_hides_the_data_directory_and_refuses_it_for_actions(string startup)
    {
        var root = SwitchBoardCli.CreateRootCommand(new UntouchedAccount(), TimeProvider.System, EnvironmentFor(startup));
        Assert.True(root.Options.Single(option => option.Name == "--data-dir").Hidden);

        var help = await RunAsync(startup, "--help");
        Assert.Equal(0, help.ExitCode);
        Assert.DoesNotContain("--data-dir", help.Output, StringComparison.Ordinal);
        foreach (var words in new string[][]
        {
            ["--data-dir", Path.Combine(_directory, "named-store"), "platform", "access", "token", "list"],
            ["platform", "access", "token", "list", "--data-dir", Path.Combine(_directory, "named-store")],
            ["--data-dir=" + Path.Combine(_directory, "named-store"), "platform", "access", "token", "list"],
        })
        {
            var refused = await RunAsync(startup, words);
            Assert.Equal(2, refused.ExitCode);
            Assert.Empty(refused.Output);
            Assert.Equal("--data-dir is not available on an installed Mac. Use the installed store." + Environment.NewLine, refused.Error);
            Assert.Empty(Directory.EnumerateFileSystemEntries(_directory));
        }

        var withHelp = await RunAsync(startup, "--data-dir", Path.Combine(_directory, "named-store"), "--help");
        if (startup == "InstalledStore")
        {
            Assert.Equal(2, withHelp.ExitCode);
            Assert.Empty(withHelp.Output);
            Assert.Equal("--data-dir is not available on an installed Mac. Use the installed store." + Environment.NewLine, withHelp.Error);
        }
        else
        {
            Assert.Equal(0, withHelp.ExitCode);
            Assert.Empty(withHelp.Error);
            Assert.Contains("Usage:", withHelp.Output, StringComparison.Ordinal);
            Assert.DoesNotContain("--data-dir", withHelp.Output, StringComparison.Ordinal);
        }

        Assert.Empty(Directory.EnumerateFileSystemEntries(_directory));
    }

    // SECURITY INVARIANT: even if the wrapper and this program disagree on a word, caller startup reaches
    // neither a store action nor a migration, and never reports a store of its own as the installed one.
    [Theory]
    [InlineData("platform", "access", "token", "list")]
    [InlineData("platform", "access", "token", "issue", "--name", "made-up", "--permission", "Observe")]
    [InlineData("platform", "access", "token", "revoke", "0199f011-0000-7000-8000-000000000001")]
    [InlineData("platform", "audit")]
    [InlineData("platform", "audit", "verify")]
    [InlineData("network", "recovery", "mode", "show")]
    [InlineData("network", "recovery", "mode", "set", "Watch")]
    public async Task Caller_startup_refuses_every_store_word_in_one_line_before_anything_is_made(params string[] words)
    {
        var (exitCode, output, error) = await RunAsync("NoStore", words);

        Assert.Equal(2, exitCode);
        Assert.Empty(output);
        Assert.Equal("This word needs the installed store. Run it through the installed switchboard command." + Environment.NewLine, error);
        Assert.Empty(Directory.EnumerateFileSystemEntries(_directory));
    }

    [Theory]
    [InlineData("")]
    [InlineData("nostore")]
    [InlineData("Source")]
    [InlineData("anything")]
    public async Task A_startup_value_the_wrapper_does_not_set_is_refused_before_any_action(string startup)
    {
        var (exitCode, output, error) = await RunAsync(startup, "platform", "access", "token", "list");

        Assert.Equal(2, exitCode);
        Assert.Empty(output);
        Assert.Equal("The command's startup is not recognised. Run the installed switchboard command." + Environment.NewLine, error);
        Assert.Empty(Directory.EnumerateFileSystemEntries(_directory));
    }

    [Fact]
    public async Task Caller_posture_reads_this_Mac_through_the_module_and_makes_no_store_anywhere_it_could_find_one()
    {
        var (exitCode, output, error) = await RunAsync("NoStore", "machine", "posture", "show");

        Assert.Equal(0, exitCode);
        Assert.Empty(error);
        Assert.Matches(@"As of\s+\d{4}-\d{2}-\d{2} \d{2}:\d{2}Z", output);
        var rows = output.Split(Environment.NewLine).Where(line => line.StartsWith("| ", StringComparison.Ordinal)).Skip(2);
        Assert.Equal(ProtectionFacts.All.Select(facts => facts.Name), rows.Select(row => row.Split('|')[1].Trim()));
        Assert.Empty(Directory.EnumerateFileSystemEntries(_directory));
    }

    [Fact]
    public async Task Caller_posture_is_not_given_the_environments_engine_settings()
    {
        _controller = "not a controller";

        var result = await RunAsync("NoStore", "machine", "posture", "show");

        Assert.Equal(0, result.ExitCode);
        Assert.Empty(result.Error);
        Assert.Contains("As of", result.Output, StringComparison.Ordinal);
        Assert.Empty(Directory.EnumerateFileSystemEntries(_directory));
    }

    // The full composition starts without opening a store. Mistaken use of any persistence path is a defect,
    // and fails before even a location is found: a database context and a migration cannot make one either.
    [Fact]
    public async Task An_unavailable_store_starts_the_composition_but_every_use_fails_loudly_without_making_a_directory()
    {
        var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { DisableDefaults = true });
        builder.Logging.ClearProviders();
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Storage:DataDirectory"] = Path.Combine(_directory, "store"),
            ["Storage:Available"] = "false",
            ["Mihomo:Controller"] = $"unix:{_directory}/no-controller.sock",
        });
        builder.Services.AddOptions<StorageOptions>().BindConfiguration(StorageOptions.SectionName);
        builder.Services.PostConfigure<StorageOptions>(options => options.StartWithoutStore());
        builder.Services.AddSwitchBoard();
        using var host = builder.Build();
        await host.StartAsync();
        try
        {
            await using var scope = host.Services.CreateAsyncScope();
            void Refused(Action use) => Assert.Equal("This program was started without a store.", Assert.Throws<InvalidOperationException>(use).Message);
            Refused(() => scope.ServiceProvider.GetRequiredService<IStorageLocation>());
            Refused(() => scope.ServiceProvider.GetRequiredService<SwitchBoardDbContext>());
            Refused(() => scope.ServiceProvider.GetServices<IStoreMigration>().ToArray());
            var refusal = await Assert.ThrowsAsync<InvalidOperationException>(() =>
                scope.ServiceProvider.GetRequiredService<IDatabaseMigrator>().MigrateAsync(CancellationToken.None));
            Assert.Equal("This program was started without a store.", refusal.Message);
            Assert.Empty(Directory.EnumerateFileSystemEntries(_directory));
        }
        finally
        {
            await host.StopAsync();
        }
    }

    [Theory]
    [InlineData(null)]
    [InlineData("InstalledStore")]
    public async Task Source_and_installed_store_startup_still_migrate_the_store_they_were_given(string? startup)
    {
        var result = await RunAsync(startup, "platform", "access", "token", "list");

        Assert.Equal(0, result.ExitCode);
        Assert.Empty(result.Error);
        var path = Path.Combine(_directory, "configured-store", SwitchBoardStorage.DatabaseFileName);
        Assert.True(File.Exists(path));
        Assert.Equal("No access tokens." + Environment.NewLine, result.Output);
    }

    // Help's parser action is checked on every word the program actually constructs, not a second list.
    // Then each real action is invoked with help, with a store path and account that would expose a mistake.
    [Theory]
    [InlineData(null)]
    [InlineData("NoStore")]
    [InlineData("InstalledStore")]
    public async Task Help_after_every_word_runs_no_action_and_opens_no_store(string? startup)
    {
        var account = new UntouchedAccount();
        var root = SwitchBoardCli.CreateRootCommand(account, TimeProvider.System, EnvironmentFor(startup));
        IEnumerable<string[]> Words(Command command, string[] path)
        {
            yield return path;
            foreach (var child in command.Subcommands)
            {
                foreach (var words in Words(child, [.. path, child.Name]))
                {
                    yield return words;
                }
            }
        }

        foreach (var path in Words(root, []))
        {
            foreach (var help in new[] { "--help", "-h", "-?" })
            {
                using var output = new StringWriter();
                using var error = new StringWriter();
                string[] words = [.. path, help];
                Assert.IsType<HelpAction>(root.Parse(words).Action);
                var exitCode = await SwitchBoardCli.RunAsync(words, output, error, account, TimeProvider.System, EnvironmentFor(startup));
                Assert.True(exitCode == 0, $"Help for '{string.Join(' ', path)}' failed: {error}");
                Assert.Contains("Usage:", output.ToString(), StringComparison.Ordinal);
                Assert.Empty(error.ToString());
                if (startup is not null)
                {
                    Assert.DoesNotContain("--data-dir", output.ToString(), StringComparison.Ordinal);
                }

                Assert.Empty(Directory.EnumerateFileSystemEntries(_directory));
            }
        }
    }

    [Theory]
    [InlineData("nonsense", "--help")]
    [InlineData("platform", "access", "token", "issue", "--name", "--help")]
    [InlineData("platform", "access", "token", "issue", "--name", "--help", "--permission", "Observe")]
    [InlineData("platform", "access", "token", "revoke", "-h")]
    [InlineData("network", "recovery", "mode", "set", "anything", "-?")]
    public async Task Help_with_incomplete_or_unrecognised_words_still_runs_no_action(params string[] words)
    {
        var result = await RunAsync("NoStore", words);

        Assert.Equal(0, result.ExitCode);
        Assert.Empty(result.Error);
        Assert.Contains("Usage:", result.Output, StringComparison.Ordinal);
        Assert.Empty(Directory.EnumerateFileSystemEntries(_directory));
    }

    [Fact]
    public async Task Caller_version_shows_the_same_version_as_source_and_uses_no_store()
    {
        var source = await RunAsync(null, "--version");
        var caller = await RunAsync("NoStore", "--version");

        Assert.Equal(0, caller.ExitCode);
        Assert.Equal(source, caller);
        Assert.NotEmpty(caller.Output.Trim());
        Assert.Empty(Directory.EnumerateFileSystemEntries(_directory));
    }

    // SECURITY INVARIANT: an exact help word before the first terminator wins over an option value.
    [Theory]
    [InlineData(null)]
    [InlineData("NoStore")]
    [InlineData("InstalledStore")]
    public async Task Help_before_a_trailing_terminator_issues_no_token_and_migrates_no_store(string? startup)
    {
        var result = await RunAsync(startup, "platform", "access", "token", "issue", "--name", "--help", "--permission", "Administer", "--");

        Assert.Equal(0, result.ExitCode);
        Assert.True(result.Output.Contains("Usage:", StringComparison.Ordinal), "The command did not show help; action output is withheld.");
        Assert.Empty(result.Error);
        Assert.Empty(Directory.EnumerateFileSystemEntries(_directory));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("NoStore")]
    [InlineData("InstalledStore")]
    public async Task Help_after_the_first_terminator_is_an_argument_and_does_not_override_a_store_word(string? startup)
    {
        var result = await RunAsync(startup, "platform", "access", "token", "list", "--", "--help");

        Assert.NotEqual(0, result.ExitCode);
        var root = SwitchBoardCli.CreateRootCommand(new UntouchedAccount(), TimeProvider.System, EnvironmentFor(startup));
        Assert.Contains("--help", root.Parse(["platform", "access", "token", "list", "--", "--help"]).UnmatchedTokens);
        Assert.Empty(Directory.EnumerateFileSystemEntries(_directory));
    }

    // A FIFO has no writer: opening it to expand a response file cannot finish. The process must finish
    // with the ordinary literal-word outcome instead, for help, refusal, and a store word in every state.
    [Theory]
    [InlineData(null, "help")]
    [InlineData(null, "refusal")]
    [InlineData(null, "store")]
    [InlineData("NoStore", "help")]
    [InlineData("NoStore", "refusal")]
    [InlineData("NoStore", "store")]
    [InlineData("InstalledStore", "help")]
    [InlineData("InstalledStore", "refusal")]
    [InlineData("InstalledStore", "store")]
    public async Task Response_files_are_never_opened_before_help_refusal_or_a_store_word(string? startup, string kind)
    {
        var fifo = Path.Combine(_directory, "response");
        var start = new ProcessStartInfo("/usr/bin/mkfifo") { UseShellExecute = false };
        start.ArgumentList.Add(fifo);
        using (var make = Process.Start(start) ?? throw new InvalidOperationException("The test's FIFO did not start."))
        {
            await make.WaitForExitAsync();
            Assert.Equal(0, make.ExitCode);
        }

        _processDeadline = TimeSpan.FromSeconds(5);
        string[] words = kind switch
        {
            "help" => ["--help", "@" + fifo],
            "refusal" => ["nonsense", "@" + fifo],
            _ => ["platform", "access", "token", "list", "@" + fifo],
        };
        var result = await RunAsync(startup, words);

        if (kind == "help")
        {
            Assert.Equal(0, result.ExitCode);
            Assert.Contains("Usage:", result.Output, StringComparison.Ordinal);
            Assert.Empty(result.Error);
        }
        else
        {
            Assert.NotEqual(0, result.ExitCode);
            if (startup == "NoStore" && kind == "store")
            {
                Assert.Empty(result.Output);
                Assert.Equal("This word needs the installed store. Run it through the installed switchboard command." + Environment.NewLine, result.Error);
            }
            else
            {
                Assert.Contains("@" + fifo, result.Error, StringComparison.Ordinal);
            }
        }

        Assert.Equal([fifo], Directory.EnumerateFileSystemEntries(_directory));
    }

    [Theory]
    [InlineData("Storage:Available")]
    [InlineData("storage:available")]
    [InlineData("STORAGE:AVAILABLE")]
    public void Ordinary_storage_configuration_cannot_disable_the_store(string key)
    {
        var services = new ServiceCollection();
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            [key] = "false",
            ["Storage:DataDirectory"] = Path.Combine(_directory, "store"),
        }).Build();
        services.AddOptions<StorageOptions>().Bind(configuration.GetSection(StorageOptions.SectionName));
        using var provider = services.BuildServiceProvider();
        var options = provider.GetRequiredService<IOptions<StorageOptions>>();

        Assert.True(options.Value.Available);
        var storage = new SwitchBoardStorage(options);
        Assert.Equal(Path.Combine(_directory, "store"), storage.DataDirectory);
        Assert.Empty(Directory.EnumerateFileSystemEntries(_directory));
    }

    [Fact]
    public void The_built_command_disables_startup_hooks_even_when_started_directly()
    {
        var root = GeneratedPipeline.FindRepositoryRoot(AppContext.BaseDirectory);
        var built = new DirectoryInfo(AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar));
        var path = Path.Combine(root, "src", "executables", "SwitchBoard.Cli", "bin", built.Parent!.Name, built.Name, "switchboard.runtimeconfig.json");
        using var configuration = JsonDocument.Parse(File.ReadAllText(path));
        var properties = configuration.RootElement.GetProperty("runtimeOptions").GetProperty("configProperties");

        Assert.True(properties.TryGetProperty("System.StartupHookProvider.IsSupported", out var supported), "The built command has no explicit startup-hook restriction.");
        Assert.False(supported.GetBoolean());
    }

    private sealed class UntouchedAccount : IAccountTrust
    {
        public AccountTrustState StateOf(X509Certificate2 certificate, string name) => throw new InvalidOperationException("Help read trust settings.");
        public bool Accepts(X509Certificate2 certificate, string name, out string? why) => throw new InvalidOperationException("Help checked trust settings.");
        public int Trust(X509Certificate2 certificate, string name) => throw new InvalidOperationException("Help trusted a certificate.");
        public int Remove(X509Certificate2 certificate) => throw new InvalidOperationException("Help removed trust.");
        public string Describe(int status) => throw new InvalidOperationException("Help described a trust operation.");
    }
}
