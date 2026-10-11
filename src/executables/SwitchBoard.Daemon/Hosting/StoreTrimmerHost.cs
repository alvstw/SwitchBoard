using SwitchBoard.Platform.Abstractions.Storage;

namespace SwitchBoard.Daemon.Hosting;

/// <summary>
/// Has the store trimmed for as long as the daemon runs, and the audit trail's chain verified in the same step:
/// once as it starts, and then once a day. The daemon is the program that stays up, so it is the one that
/// hosts the trimmer; a command that runs and ends trims nothing. When it trims, what goes, and what a break
/// of the chain is, are the platform's to decide.
/// </summary>
internal sealed class StoreTrimmerHost(IStoreTrimmer trimmer) : BackgroundService
{
    protected override Task ExecuteAsync(CancellationToken stoppingToken) => trimmer.RunAsync(stoppingToken);
}
