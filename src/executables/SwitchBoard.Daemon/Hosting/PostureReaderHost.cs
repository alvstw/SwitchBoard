using SwitchBoard.Machine.Abstractions.Posture;

namespace SwitchBoard.Daemon.Hosting;

/// <summary>
/// Has this Mac's posture read for as long as the daemon runs: once as it starts, and then every fifteen
/// minutes. The daemon is the program that stays up, so it is the one that hosts the reading; a command that
/// runs and ends reads posture once, when it is asked for. When it is read, and what a source that fails comes
/// to, are the machine module's to decide.
/// </summary>
internal sealed class PostureReaderHost(IPostureReader reader) : BackgroundService
{
    protected override Task ExecuteAsync(CancellationToken stoppingToken) => reader.RunAsync(stoppingToken);
}
