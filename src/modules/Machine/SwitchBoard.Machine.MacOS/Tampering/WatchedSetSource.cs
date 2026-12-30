using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Domain.Tampering;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Machine.Internal.Tampering;
using SwitchBoard.Machine.MacOS.Posture;

namespace SwitchBoard.Machine.MacOS.Tampering;

internal abstract class WatchedSetSource(
    IRunningMacOsVersionProvider versionProvider,
    WatchedSet set,
    string source) : IWatchedSetSource
{
    public string Name => Set.ToString();
    public WatchedSet Set => set;
    public string Source => source;
    // Verified on macOS 27.2.1 and re-verified on macOS 27.3.1 (LaunchItems requires service-account home handling).
    public VerifiedVersions VerifiedOn { get; } = VerifiedVersions.Of("27", "27");

    protected abstract UnitResult Read(WatchedMembers members, CancellationToken cancellationToken);

    public ValueTask<SetReading> ReadAsync(DateTimeOffset atUtc, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var members = new WatchedMembers();
        UnitResult result;
        try
        {
            result = Read(members, cancellationToken);
        }
        catch (Exception error) when (SourceReadings.IsReadFailure(error))
        {
            result = SourceReadings.Failure(error);
        }

        // SECURITY INVARIANT: PRES-MACHINE-READERS
        // Discard the entire attempt on failure. No partial inventory or OS exception text escapes.
        if (result.IsFailure)
        {
            var fault = result.Error as SourceReadError;
            return ValueTask.FromResult(SetReading.NotRead(Set, fault?.Why ?? NotReadReason.Failed,
                Source, atUtc, fault?.Message ?? "Reading this watched set failed."));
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

        var reading = SetReading.Of(Set, members.Items, Source, atUtc, $"Read {members.Items.Count} members.");
        return ValueTask.FromResult(reading.TakenOn(running, VerifiedOn));
    }
}

/// <summary>Validate the whole input before giving it to SetReading for ordinal ordering.</summary>
internal sealed class WatchedMembers
{
    private readonly List<WatchedMember> _items = [];
    private readonly HashSet<MemberIdentity> _seen = [];

    public IReadOnlyList<WatchedMember> Items => _items;

    public UnitResult Add(string name, Fingerprint fingerprint, string? detail = null)
    {
        if (_items.Count >= TamperingLimits.MostMembers)
        {
            return new SourceReadError(ReadFault.TooManyValues, $"The set exceeds {TamperingLimits.MostMembers} members.");
        }

        if (!MemberIdentity.Create(name).TryGetValue(out var identity) || !_seen.Add(identity))
        {
            return new SourceReadError(ReadFault.NotAPlainValue, "A member identity is invalid or repeated.");
        }

        _items.Add(new WatchedMember(identity, fingerprint, detail));
        return UnitResult.Success();
    }
}
