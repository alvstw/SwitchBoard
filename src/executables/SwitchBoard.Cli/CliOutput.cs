using SwitchBoard.Output;

namespace SwitchBoard.Cli;

/// <summary>
/// Chooses how the CLI's output appears: on a terminal, the terminal's colours and ruled tables; anywhere else,
/// a file or another program, the plain output every program of SwitchBoard shares.
/// </summary>
internal static class CliOutput
{
    public static IOutput For(TextWriter writer) =>
        IsTerminal(writer) ? new SpectreOutput(writer) : new PlainOutput(writer);

    // A terminal is this process's own output or error stream, when nothing has redirected it.
    private static bool IsTerminal(TextWriter writer) =>
        (ReferenceEquals(writer, Console.Out) && !Console.IsOutputRedirected)
        || (ReferenceEquals(writer, Console.Error) && !Console.IsErrorRedirected);
}
