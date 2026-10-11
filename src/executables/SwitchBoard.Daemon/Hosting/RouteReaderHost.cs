using SwitchBoard.Network.Abstractions.Connectivity;

namespace SwitchBoard.Daemon.Hosting;

/// <summary>
/// Has this Mac's own routes read for as long as the daemon runs: once as it starts, and then every thirty
/// seconds, whatever the recovery mode. The daemon is the program that stays up, so it is the one that hosts
/// the reading. When it is read, what a reading that fails comes to, and what the rules make of it are the
/// network module's to decide; nothing is done to a route because of it.
/// </summary>
internal sealed class RouteReaderHost(IRouteReader reader) : BackgroundService
{
    protected override Task ExecuteAsync(CancellationToken stoppingToken) => reader.RunAsync(stoppingToken);
}
