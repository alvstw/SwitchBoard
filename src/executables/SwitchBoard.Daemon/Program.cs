using System.Runtime.InteropServices;
using SwitchBoard.Daemon.Hosting;

namespace SwitchBoard.Daemon;

internal static class Program
{
    public static async Task<int> Main(string[] args)
    {
        var parsed = DaemonOptions.ParseArgs(args, TimeProvider.System);
        if (parsed.IsFailure)
        {
            Console.Error.WriteLine(parsed.Error.Message);
            return 2;
        }
        if (parsed.Value.ShowHelp)
        {
            Console.WriteLine(DaemonOptions.Usage);
            return 0;
        }

        using var stop = new CancellationTokenSource();
        void Stop(PosixSignalContext signal)
        {
            signal.Cancel = true;
            stop.Cancel();
        }
        using var interrupt = PosixSignalRegistration.Create(PosixSignal.SIGINT, Stop);
        using var terminate = PosixSignalRegistration.Create(PosixSignal.SIGTERM, Stop);
        var emitToSystemLog = parsed.Value.SandboxRoot is null;
        try
        {
            await using var daemon = new SwitchBoardDaemonHost(parsed.Value);
            var started = await daemon.StartAsync(stop.Token);
            if (started.IsFailure)
            {
                DaemonDiagnosticLog.ReportStartupFailure(started.Error.Message, emitToSystemLog);
                return 1;
            }
            if (parsed.Value.SandboxRoot is not null) Console.WriteLine($"HTTPS listening on 127.0.0.1:{daemon.BoundHttpsPort}");
            await daemon.WaitForShutdownAsync(stop.Token);
            return 0;
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { return 0; }
        catch (Exception ex)
        {
            DaemonDiagnosticLog.ReportStartupFailure($"Daemon stopped unexpectedly ({ex.GetType().Name}).", emitToSystemLog);
            return 1;
        }
    }
}
