using SwitchBoard.Cli;
using SwitchBoard.Output;

// SECURITY INVARIANT: the CLI administers access tokens as the account that owns the data directory. Run as
// root it would bypass that ownership check and leave root-owned files behind, so it refuses.
if (Environment.IsPrivilegedProcess)
{
    CliOutput.For(Console.Error).Error("switchboard must not run as root. Run it as the operator account.");
    return 1;
}

return await SwitchBoardCli.RunAsync(args, Console.Out, Console.Error);
