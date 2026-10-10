using CSharpFunctionalExtensions;
using SwitchBoard.Application.Contracts.Engine;
using SwitchBoard.Application.Messaging;
using SwitchBoard.Domain.Shared.Engine;
using Wolverine;

namespace SwitchBoard.Daemon.Hosting;

/// <summary>
/// Says, once at start, whether SwitchBoard holds the only way to steer the engine. The controller is
/// root-equivalent, so an exposed one is the first thing an operator reading the log should see.
/// </summary>
internal sealed class ControllerExposureReporter(
    IServiceScopeFactory scopeFactory,
    IHostApplicationLifetime lifetime,
    ILogger<ControllerExposureReporter> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var started = new TaskCompletionSource();
        await using var registration = lifetime.ApplicationStarted.Register(() => started.TrySetResult());
        await started.Task.WaitAsync(stoppingToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        if (stoppingToken.IsCancellationRequested)
        {
            return;
        }

        await using var scope = scopeFactory.CreateAsyncScope();
        var status = await scope.ServiceProvider.GetRequiredService<IMessageBus>().RequestAsync(new GetEngineStatus(), stoppingToken);
        if (!status.TryGetValue(out var engine, out var error))
        {
            logger.LogWarning("The engine could not be asked how its controller is exposed: {Reason}", error.Message);
            return;
        }

        switch (engine.Controller.Exposure)
        {
            case ControllerExposure.Open:
                logger.LogWarning(
                    "The engine's controller answers on loopback TCP without a secret. Any local process can steer the engine and bypass SwitchBoard.");
                break;
            case ControllerExposure.SecretProtected:
                logger.LogInformation(
                    "The engine's controller is reachable over {Transport}; a TCP controller also answers, protected by a secret.",
                    engine.Controller.Transport);
                break;
            case ControllerExposure.Closed:
                logger.LogInformation("The engine's controller is reachable only through its Unix socket.");
                break;
            default:
                logger.LogWarning("How the engine's controller is exposed could not be determined.");
                break;
        }
    }
}
