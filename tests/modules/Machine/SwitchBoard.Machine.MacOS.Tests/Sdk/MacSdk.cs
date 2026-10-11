using System.Diagnostics;
using System.Text.Json;

namespace SwitchBoard.Machine.MacOS.Tests.Sdk;

/// <summary>
/// The macOS SDK and the system's compiler, when this Mac has them, found without asking anyone to install
/// them. A Mac that only runs the tests has neither, and then nothing here is run.
/// </summary>
/// <param name="Compiler">The C compiler, by its full path.</param>
/// <param name="Root">The SDK: the folder its headers and its lists of symbols are under.</param>
/// <param name="Architectures">The kinds of Mac the SDK says it has headers for.</param>
internal sealed record MacSdk(string Compiler, string Root, IReadOnlyList<string> Architectures)
{
    private static readonly TimeSpan MostToWait = TimeSpan.FromMinutes(2);

    private static readonly Lazy<MacSdk?> Looked = new(Look);

    /// <summary>The SDK on this Mac, or nothing when it has none.</summary>
    public static MacSdk? Installed => Looked.Value;

    /// <summary>
    /// Compiles one C file for one kind of Mac against the SDK's headers, and makes nothing: only whether it
    /// compiles is asked. Every warning is an error.
    /// </summary>
    public (bool Compiled, string Said) Compile(string file, string architecture)
    {
        var ran = Run(Compiler, "-x", "c", "-std=c11", "-fsyntax-only", "-Wall", "-Werror", "-arch", architecture, "-isysroot", Root, file);
        return (ran is { Exit: 0 }, ran is null ? "The compiler could not be started." : ran.Value.Error);
    }

    private static MacSdk? Look()
    {
        // The compiler at /usr/bin is a stand-in that offers to install the developer tools when there are none.
        // xcode-select only says where they are, and offers nothing, so it is asked first and the rest only
        // when it has named a folder that is there.
        if (Run("/usr/bin/xcode-select", "-p") is not { Exit: 0 } developer || !Directory.Exists(developer.Output))
        {
            return null;
        }

        if (Run("/usr/bin/xcrun", "--sdk", "macosx", "--show-sdk-path") is not { Exit: 0 } sdk
            || !File.Exists(Path.Combine(sdk.Output, "usr/include/sys/mount.h")))
        {
            return null;
        }

        if (Run("/usr/bin/xcrun", "--sdk", "macosx", "--find", "clang") is not { Exit: 0 } compiler || !File.Exists(compiler.Output))
        {
            return null;
        }

        return new MacSdk(compiler.Output, sdk.Output, ArchitecturesOf(sdk.Output));
    }

    // The SDK says in its own settings which kinds of Mac it is for. One that does not say is taken to have
    // said nothing, and then no kind of Mac is checked that it did not name.
    private static List<string> ArchitecturesOf(string sdk)
    {
        try
        {
            using var settings = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(sdk, "SDKSettings.json")));
            return [.. settings.RootElement.GetProperty("SupportedTargets").GetProperty("macosx").GetProperty("Archs").EnumerateArray().Select(named => named.GetString() ?? string.Empty)];
        }
        catch (Exception unreadable) when (unreadable is IOException or UnauthorizedAccessException or JsonException or KeyNotFoundException or InvalidOperationException)
        {
            return [];
        }
    }

    private static (int Exit, string Output, string Error)? Run(string program, params string[] arguments)
    {
        try
        {
            var start = new ProcessStartInfo(program) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
            foreach (var argument in arguments)
            {
                start.ArgumentList.Add(argument);
            }

            using var process = Process.Start(start);
            if (process is null)
            {
                return null;
            }

            var output = process.StandardOutput.ReadToEndAsync();
            var error = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(MostToWait))
            {
                process.Kill(entireProcessTree: true);
                return null;
            }

            return (process.ExitCode, output.GetAwaiter().GetResult().Trim(), error.GetAwaiter().GetResult().Trim());
        }
        catch (Exception notRun) when (notRun is System.ComponentModel.Win32Exception or IOException or InvalidOperationException)
        {
            return null;
        }
    }
}

/// <summary>
/// A test that needs the macOS SDK, for one kind of Mac. Where this Mac has no SDK, or the SDK is not for that
/// kind of Mac, the test is not run and is reported as skipped, with the reason: a check that did not run is
/// never reported as one that passed.
/// </summary>
[AttributeUsage(AttributeTargets.Method)]
internal sealed class NeedsTheSdkFactAttribute : FactAttribute
{
    public NeedsTheSdkFactAttribute(string architecture)
    {
        Architecture = architecture;
        if (MacSdk.Installed is not { } sdk)
        {
            Skip = $"NOT CHECKED: this Mac has no macOS SDK and compiler, so the adapter's layouts, constants, and signatures were not held to the SDK's headers for {architecture}. Install Xcode or its command line tools and run the tests again.";
        }
        else if (!sdk.Architectures.Contains(architecture, StringComparer.Ordinal))
        {
            Skip = $"NOT CHECKED: the macOS SDK on this Mac does not name {architecture} among the kinds of Mac it is for, so the adapter's layouts, constants, and signatures were not held to its headers for {architecture}.";
        }
    }

    public string Architecture { get; }
}
