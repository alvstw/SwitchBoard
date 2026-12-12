using System.Globalization;
using System.Text.Json;

namespace SwitchBoard.Cli.Tests;

internal sealed class TestClock : TimeProvider
{
    public override DateTimeOffset GetUtcNow() => new(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);
}

internal sealed class CliDirectory : IDisposable
{
    // Leave room for the entire installation path and socket name in Darwin's sun_path.
    public string Root { get; } = "/private/tmp/sbcli-" + Guid.NewGuid().ToString("N")[..12];

    public CliDirectory() =>
        Directory.CreateDirectory(Root, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

    public void Dispose() => Directory.Delete(Root, recursive: true);
}

internal sealed record CliResult(int ExitCode, string Output, string Error)
{
    public static async Task<CliResult> RunAsync(SwitchBoardCliApp app, params string[] args)
    {
        using var stdout = new StringWriter(CultureInfo.InvariantCulture);
        using var stderr = new StringWriter(CultureInfo.InvariantCulture);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var code = await app.RunAsync(args, stdout, stderr, timeout.Token);
        return new(code, stdout.ToString(), stderr.ToString());
    }

    public string Success()
    {
        Assert.Equal(0, ExitCode);
        Assert.Empty(Error);
        return Output;
    }

    public JsonElement Json() => JsonSerializer.Deserialize<JsonElement>(Success());

    public void AssertFailure(int exitCode, string message)
    {
        Assert.Equal(exitCode, ExitCode);
        Assert.Empty(Output);
        Assert.Equal(message + "\n", Error);
    }

    public override string ToString() => $"CLI exit {ExitCode}";
}
