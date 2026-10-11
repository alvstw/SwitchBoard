using SwitchBoard.Network.Abstractions.Connectivity;

namespace SwitchBoard.Daemon.Hosting;

/// <summary>
/// Runs the network monitor for as long as the daemon runs. The daemon is the program that stays up, so it is
/// the one that hosts it; whether the monitor does anything is the monitor's own setting, and it is off unless
/// someone switches it on.
/// </summary>
internal sealed class NetworkMonitorHost(INetworkMonitor monitor) : BackgroundService
{
    protected override Task ExecuteAsync(CancellationToken stoppingToken) => monitor.RunAsync(stoppingToken);
}
