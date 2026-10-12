using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;

namespace SwitchBoard.Cli;

internal enum CliStartup
{
    Source,
    NoStore,
    InstalledStore,
}

internal static class CliStartupEnvironment
{
    public const string Variable = "SWITCHBOARD_CLI_STARTUP";

    public static Result<CliStartup, Error> Read(Func<string, string?> environment) => environment(Variable) switch
    {
        null => CliStartup.Source,
        "NoStore" => CliStartup.NoStore,
        "InstalledStore" => CliStartup.InstalledStore,
        _ => new InvalidValueError("The command's startup is not recognised. Run the installed switchboard command."),
    };
}
