using System.Globalization;
using System.Security.Cryptography;
using System.Threading.Channels;
using SwitchBoard.Kernel;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Contracts.Access;

namespace SwitchBoard.Platform.Application.Messaging;

public sealed class EventStreamHub : IEventStreamHub
{
    public const int MaxSubscribers = 32;
    public const int Capacity = 128;
    public const int RingCapacity = 256;
    private readonly Lock _gate = new();
    private readonly HashSet<ISubscription> _subscribers = [];
    private readonly string _epoch = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8));
    private readonly Queue<StreamedDaemonEvent> _ring = new(RingCapacity);
    private long _sequence;

    public StreamWatermarkDto CurrentWatermark
    {
        get
        {
            lock (_gate)
            {
                return new(_epoch, _sequence);
            }
        }
    }

    public int ActiveSubscriberCount
    {
        get
        {
            lock (_gate)
            {
                return _subscribers.Count;
            }
        }
    }

    public Result<IAsyncEnumerable<DaemonStreamEvent>> Subscribe(
        AccessPermission permission, CancellationToken cancellationToken = default) =>
        SubscribeCore(permission, cancellationToken, static item => item.Event);

    public Result<IAsyncEnumerable<StreamedDaemonEvent>> SubscribeSequenced(
        AccessPermission permission, CancellationToken cancellationToken = default) =>
        SubscribeCore(permission, cancellationToken, static item => item);

    private Result<IAsyncEnumerable<T>> SubscribeCore<T>(
        AccessPermission permission, CancellationToken cancellationToken, Func<StreamedDaemonEvent, T> project)
    {
        if (!Enum.IsDefined(permission))
        {
            return new ForbiddenError("Unknown stream permission.");
        }

        lock (_gate)
        {
            // SECURITY INVARIANT: INV-BOUNDED-SSE
            // Admission and reservation are atomic, including readers that have not started yet.
            if (_subscribers.Count >= MaxSubscribers)
            {
                return new UnavailableError("The event stream subscriber limit has been reached.");
            }

            var subscription = new Subscription<T>(this, permission, project);
            _subscribers.Add(subscription);
            subscription.RegisterCancellation(cancellationToken);
            return subscription;
        }
    }

    public void Publish(DaemonStreamEvent streamEvent)
    {
        if (!Enum.IsDefined(streamEvent.RequiredPermission))
        {
            return;
        }

        lock (_gate)
        {
            var item = new StreamedDaemonEvent(_epoch, checked(++_sequence), streamEvent);
            if (_ring.Count == RingCapacity)
            {
                _ring.Dequeue();
            }

            _ring.Enqueue(item);
            foreach (var subscriber in _subscribers)
            {
                subscriber.Offer(item);
            }
        }
    }

    public StreamReplayResult ReplaySince(string? lastEventId, AccessPermission permission)
    {
        if (string.IsNullOrWhiteSpace(lastEventId))
        {
            return new(CurrentWatermark, ResyncRequired: false, []);
        }

        if (!Enum.IsDefined(permission) || !TryParseSequence(lastEventId, out var sequence))
        {
            return new(CurrentWatermark, ResyncRequired: true, []);
        }

        lock (_gate)
        {
            var watermark = new StreamWatermarkDto(_epoch, _sequence);
            // The cursor immediately before the oldest retained event can still replay the entire ring.
            if (sequence > _sequence || sequence < _sequence - _ring.Count)
            {
                return new(watermark, ResyncRequired: true, []);
            }

            var events = new List<StreamedDaemonEvent>();
            foreach (var item in _ring)
            {
                if (item.Sequence > sequence && permission >= item.Event.RequiredPermission)
                {
                    events.Add(item);
                }
            }

            return new(watermark, ResyncRequired: false, events);
        }
    }

    private bool TryParseSequence(string eventId, out long sequence)
    {
        sequence = 0;
        if (!eventId.StartsWith(_epoch, StringComparison.Ordinal) ||
            eventId.Length <= _epoch.Length || eventId[_epoch.Length] != ':')
        {
            return false;
        }

        var digits = eventId.AsSpan(_epoch.Length + 1);
        return digits.Length is > 0 and <= 19 &&
            !digits.ContainsAnyExceptInRange('0', '9') &&
            long.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out sequence);
    }

    private interface ISubscription
    {
        void Offer(StreamedDaemonEvent item);
    }

    private sealed class Subscription<T>(EventStreamHub hub, AccessPermission permission, Func<StreamedDaemonEvent, T> project)
        : ISubscription, IAsyncEnumerable<T>, IAsyncEnumerator<T>
    {
        private readonly Channel<T> _channel = Channel.CreateBounded<T>(
            new BoundedChannelOptions(Capacity) { SingleReader = true, FullMode = BoundedChannelFullMode.DropOldest });
        private CancellationTokenRegistration _subscriptionCancellation;
        private CancellationTokenRegistration _readerCancellation;
        private bool _hasReader;
        private volatile bool _closed;

        public T Current { get; private set; } = default!;

        public void RegisterCancellation(CancellationToken token) =>
            _subscriptionCancellation = token.UnsafeRegister(static state => ((Subscription<T>)state!).Close(), this);

        public void Offer(StreamedDaemonEvent item)
        {
            if (permission >= item.Event.RequiredPermission)
            {
                _channel.Writer.TryWrite(project(item));
            }
        }

        public IAsyncEnumerator<T> GetAsyncEnumerator(CancellationToken cancellationToken = default)
        {
            lock (hub._gate)
            {
                if (_hasReader)
                {
                    throw new InvalidOperationException("A subscription supports one reader.");
                }

                _hasReader = true;
                if (!_closed)
                {
                    _readerCancellation = cancellationToken.UnsafeRegister(static state => ((Subscription<T>)state!).Close(), this);
                }

                return this;
            }
        }

        public async ValueTask<bool> MoveNextAsync()
        {
            while (!_closed && await _channel.Reader.WaitToReadAsync())
            {
                if (_channel.Reader.TryRead(out var next))
                {
                    Current = next;
                    return !_closed;
                }
            }

            return false;
        }

        public ValueTask DisposeAsync()
        {
            Close();
            return ValueTask.CompletedTask;
        }

        private void Close()
        {
            lock (hub._gate)
            {
                if (hub._subscribers.Remove(this))
                {
                    _closed = true;
                    _subscriptionCancellation.Unregister();
                    _readerCancellation.Unregister();
                    _channel.Writer.TryComplete();
                }
            }
        }
    }
}
