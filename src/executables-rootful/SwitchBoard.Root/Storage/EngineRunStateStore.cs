using SwitchBoard.Root.Ipc;
using SwitchBoard.Root.Layout;
using SwitchBoard.Root.MacOS.Native;
using SwitchBoard.Root.Runtime;

namespace SwitchBoard.Root.Storage;

public sealed record EngineRunStateRecord(int SchemaVersion, bool DesiredRunning, DateTimeOffset UpdatedAtUtc);

public sealed class EngineRunStateStore(RootLayout layout, RootFilesystem files)
{
    // SECURITY INVARIANT: INV-STATE-LEAST-PRIVILEGE & PRES-ROOT-PLACEMENT
    // state/engine-run-state.json stays 0600 root:wheel under 0750 state/; malformed, wrong-mode,
    // or non-UTC records fail closed to DesiredRunning = false without overwriting the file on read.
    public EngineRunStateRecord? Read()
    {
        var value = files.Read(layout.EngineRunStatePath, RootJsonContext.Default.EngineRunStateRecord);
        if (value is not null && (value.SchemaVersion != 1 || value.UpdatedAtUtc.Offset != TimeSpan.Zero))
        {
            throw new InvalidDataException("Invalid engine run state.");
        }

        return value;
    }

    public bool TryReadDesiredRunning(out bool corrupted)
    {
        try
        {
            corrupted = false;
            return Read()?.DesiredRunning ?? false;
        }
        catch (Exception ex) when (PrivateFiles.IsStorageFailure(ex))
        {
            corrupted = true;
            RootDiagnosticLog.ReportFailure(
                $"Engine run state failed closed ({ex.GetType().Name}).",
                emitToSystemLog: !layout.IsSandbox);
            return false;
        }
    }

    public void Save(bool desiredRunning, DateTimeOffset updatedAtUtc)
    {
        if (updatedAtUtc.Offset != TimeSpan.Zero)
        {
            throw new ArgumentException("Engine run state timestamp must be UTC.", nameof(updatedAtUtc));
        }

        var record = new EngineRunStateRecord(1, desiredRunning, updatedAtUtc);
        files.Write(layout.EngineRunStatePath, record, RootJsonContext.Default.EngineRunStateRecord);
    }
}
