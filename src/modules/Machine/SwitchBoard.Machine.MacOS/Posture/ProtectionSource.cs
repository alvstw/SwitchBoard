using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Internal.Posture;

namespace SwitchBoard.Machine.MacOS.Posture;

/// <summary>One observation. A source says which versions its interpretation was verified on.</summary>
internal abstract class ProtectionSource(
    IRunningMacOsVersionProvider versionProvider,
    Protection protection,
    string source) : IProtectionSource
{
    public string Name => ProtectionFacts.Of(Protection).Name;
    public Protection Protection { get; } = protection;
    public string Source { get; } = source;
    public abstract VerifiedVersions VerifiedOn { get; }

    protected abstract Result<PostureReading> Read(DateTimeOffset at);

    // SECURITY INVARIANT: PRES-MACHINE-READERS
    // A source is asked on every version, even if the version cannot be determined. Only the model
    // can judge the result against the source's verification range. A failed read has no on/off state.
    public ValueTask<PostureReading> ReadAsync(DateTimeOffset atUtc, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Result<PostureReading> result;
        try
        {
            result = Read(atUtc);
        }
        catch (Exception error) when (SourceReadings.IsReadFailure(error))
        {
            result = SourceReadings.Failure(error);
        }

        if (result.IsFailure)
        {
            return ValueTask.FromResult(result.Error.NotRead(Protection, Source, atUtc));
        }

        MacOSVersion? running;
        try
        {
            running = versionProvider.ReadCurrentVersion();
        }
        catch (Exception error) when (SourceReadings.IsReadFailure(error))
        {
            running = null;
        }

        return ValueTask.FromResult(result.Value.TakenOn(running, VerifiedOn));
    }
}
