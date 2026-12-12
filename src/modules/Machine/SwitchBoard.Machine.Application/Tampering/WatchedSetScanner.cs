using SwitchBoard.Machine.Application.Posture;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Domain.Tampering;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Machine.Internal.Tampering;

namespace SwitchBoard.Machine.Application.Tampering;

internal sealed class WatchedSetScanner
{
    private readonly IRunningMacOsVersionProvider _versionProvider;
    private readonly BoundedRead<MacOSVersion?> _version;
    private readonly Dictionary<WatchedSet, Reader> _readers = [];

    public WatchedSetScanner(IReadOnlyList<IWatchedSetSource> sources, IRunningMacOsVersionProvider versionProvider, TimeProvider clock)
    {
        _versionProvider = versionProvider;
        _version = new(clock);
        foreach (var source in sources)
        {
            if (source is null || !Enum.IsDefined(source.Set) || !_readers.TryAdd(source.Set, new Reader(source, clock)))
            {
                throw new ArgumentException("Each source must read one distinct, known watched set.", nameof(sources));
            }
        }
    }

    public async Task<Inventory> ScanAsync(DateTimeOffset at, TimeSpan deadline, CancellationToken cancellationToken)
    {
        var version = _version.RunAsync(_ => ValueTask.FromResult(_versionProvider.ReadCurrentVersion()),
            static _ => null, deadline, cancellationToken);
        var readings = await Task.WhenAll(_readers.Values.Select(reader => reader.ReadAsync(at, deadline, cancellationToken)));
        var running = await version;
        cancellationToken.ThrowIfCancellationRequested();

        // Inventory supplies a NoSource reading for every omitted set, including an entirely empty registry.
        return Inventory.From(at, running, readings.Select(reading => reading.TakenOn(running, _readers[reading.Set].Source.VerifiedOn)));
    }

    private sealed class Reader(IWatchedSetSource source, TimeProvider clock)
    {
        private readonly BoundedRead<SetReading> _slot = new(clock);
        public IWatchedSetSource Source => source;

        public Task<SetReading> ReadAsync(DateTimeOffset at, TimeSpan deadline, CancellationToken cancellationToken)
        {
            SetReading Unread(bool timedOut) => SetReading.NotRead(source.Set,
                timedOut ? NotReadReason.NoAnswerInTime : NotReadReason.Failed, source.Source, at,
                timedOut ? "The source did not answer in time." : "Reading this watched set failed.");

            return _slot.RunAsync(async token =>
            {
                var reading = await source.ReadAsync(at, token);
                return reading?.Set == source.Set ? reading : Unread(false);
            }, Unread, deadline, cancellationToken);
        }
    }
}
