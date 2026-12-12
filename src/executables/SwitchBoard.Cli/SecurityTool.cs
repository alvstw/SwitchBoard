using System.ComponentModel;
using System.Diagnostics;
using System.Text;

namespace SwitchBoard.Cli;

internal delegate Task<SecurityReply> SecurityCommand(string home, CancellationToken cancellation, params string[] arguments);

internal readonly record struct SecurityReply(int ExitCode, string Output = "", string Error = "")
{
    public override string ToString() => $"security exit {ExitCode}";
}

internal static class SecurityTool
{
    internal static ProcessStartInfo StartInfo(string home, string[] arguments)
    {
        var start = new ProcessStartInfo("/usr/bin/security")
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        start.Environment.Clear();
        start.Environment["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin";
        start.Environment["HOME"] = home;
        foreach (var argument in arguments) start.ArgumentList.Add(argument);
        return start;
    }

    internal static async Task<SecurityReply> RunAsync(string home, CancellationToken cancellation, params string[] arguments)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        timeout.CancelAfter(TimeSpan.FromSeconds(60));
        var ct = timeout.Token;
        using var process = new Process { StartInfo = StartInfo(home, arguments) };
        try
        {
            ct.ThrowIfCancellationRequested();
            if (!process.Start()) return new(-1);
            try
            {
                process.StandardInput.Close();
                var output = ReadAsync(process.StandardOutput, ct);
                var error = ReadAsync(process.StandardError, ct);
                await Task.WhenAll(output, error, process.WaitForExitAsync(ct));
                return new(process.ExitCode, await output, await error);
            }
            finally
            {
                if (!process.HasExited)
                {
                    process.Kill();
                    await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
                }
            }
        }
        catch (Exception e) when (e is Win32Exception or IOException or InvalidOperationException or
            OperationCanceledException or TimeoutException)
        {
            // No diagnostic from security (including other keychain entries) goes to the terminal.
            return new(-1);
        }
    }

    private static async Task<string> ReadAsync(StreamReader stream, CancellationToken ct)
    {
        const int maxChars = 4 * 1024 * 1024;
        var buffer = new char[8192];
        var text = new StringBuilder();
        while (await stream.ReadAsync(buffer, ct) is > 0 and var count)
        {
            if (text.Length + count > maxChars) throw new IOException("Keychain listing exceeds its limit.");
            text.Append(buffer, 0, count);
        }
        return text.ToString();
    }
}
