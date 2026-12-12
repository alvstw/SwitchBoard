using System.Text.Json;
using SwitchBoard.Composition;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Contracts.Access;

namespace SwitchBoard.Daemon.Http;

internal sealed record StreamConnected(string Epoch, long Sequence, AccessPermission Permission);
internal sealed record StreamResync(string Epoch, long Sequence, string Reason);
internal sealed record StreamEventData(string Epoch, long Sequence, string EventKind, DateTimeOffset OccurredAtUtc,
    string Summary, JsonElement? Payload);

internal static class EventStream
{
    private static readonly TimeSpan Heartbeat = TimeSpan.FromSeconds(15);

    internal static async Task ServeAsync(HttpContext http, SwitchBoardRuntime runtime, AccessPermission permission,
        SecurityMiddleware security, TimeProvider clock, CancellationToken stopping)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(http.RequestAborted, stopping);
        var ct = linked.Token;
        // Subscribe before taking the replay cut. Anything arriving in between is covered by the watermark.
        var subscription = runtime.Events.SubscribeSequenced(permission, ct);
        if (subscription.IsFailure)
        {
            await SecurityMiddleware.FailAsync(http, subscription.Error);
            return;
        }

        await using var events = subscription.Value.GetAsyncEnumerator(ct);
        var lastEventId = http.Request.Headers.TryGetValue("Last-Event-ID", out var header) ? header.ToString() : null;
        var replay = runtime.Events.ReplaySince(lastEventId, permission);
        var watermark = replay.Watermark;
        var cursor = watermark.Sequence;
        using var timer = new PeriodicTimer(Heartbeat, clock);
        http.Response.ContentType = "text/event-stream";
        try
        {
            await WriteAsync($"{watermark.Epoch}:{cursor}", "stream.connected",
                new StreamConnected(watermark.Epoch, cursor, permission));
            if (!await AuthorizedAsync()) return;
            if (replay.ResyncRequired)
            {
                await ResyncAsync(watermark, "cursor_expired_or_epoch_changed");
            }
            else
            {
                foreach (var item in replay.Events)
                {
                    if (!await AuthorizedAsync()) return;
                    await DeliverAsync(item);
                }
            }

            var tick = timer.WaitForNextTickAsync(ct).AsTask();
            var pending = events.MoveNextAsync().AsTask();
            while (!ct.IsCancellationRequested)
            {
                await Task.WhenAny(tick, pending);
                if (!await AuthorizedAsync()) return;
                if (tick.IsCompleted)
                {
                    if (!await tick) break;
                    await http.Response.WriteAsync(": keep-alive\n\n", ct);
                    await http.Response.Body.FlushAsync(ct);
                    tick = timer.WaitForNextTickAsync(ct).AsTask();
                    continue;
                }
                if (!await pending) break;
                var item = events.Current;
                if (item.Sequence > cursor)
                {
                    // The hub may drop old items under pressure. Only a missing *permitted* event is a gap.
                    if (item.Sequence > cursor + 1 && HasGap(item))
                    {
                        var current = runtime.Events.CurrentWatermark;
                        await ResyncAsync(current, "queue_overflow");
                        cursor = current.Sequence;
                    }
                    else
                    {
                        await DeliverAsync(item);
                        cursor = item.Sequence;
                    }
                }
                pending = events.MoveNextAsync().AsTask();
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }

        bool HasGap(StreamedDaemonEvent item)
        {
            var gap = runtime.Events.ReplaySince($"{watermark.Epoch}:{cursor}", permission);
            return gap.ResyncRequired || gap.Events.Count == 0 || gap.Events[0].Sequence != item.Sequence;
        }

        // SECURITY INVARIANT: INV-BOUNDED-SSE
        // A successful handshake is never authority to keep reading after revocation or a downgrade.
        async Task<bool> AuthorizedAsync()
        {
            var caller = await security.AuthenticateAsync(http.Request, ct);
            if (caller is not null && Enum.IsDefined(caller.Actor.Permission) && caller.Actor.Permission >= permission)
                return true;
            var current = runtime.Events.CurrentWatermark;
            await WriteAsync($"{current.Epoch}:{current.Sequence}",
                caller is null ? "session.revoked" : "session.changed", current);
            return false;
        }

        Task ResyncAsync(StreamWatermarkDto current, string reason) =>
            WriteAsync($"{current.Epoch}:{current.Sequence}", "resync.required",
                new StreamResync(current.Epoch, current.Sequence, reason));

        Task DeliverAsync(StreamedDaemonEvent item)
        {
            var e = item.Event;
            if (!Enum.IsDefined(e.RequiredPermission) || e.RequiredPermission > permission ||
                e.EventKind.AsSpan().ContainsAny('\r', '\n', '\0')) throw new InvalidDataException();
            var data = new StreamEventData(item.Epoch, item.Sequence, e.EventKind, e.OccurredAtUtc, e.Summary,
                e.PayloadJson is null ? null : JsonElement.Parse(e.PayloadJson));
            return WriteAsync(item.EventId, e.EventKind, data);
        }

        async Task WriteAsync<T>(string id, string kind, T data)
        {
            if (id.AsSpan().ContainsAny('\r', '\n', '\0')) throw new InvalidDataException();
            await http.Response.WriteAsync($"id: {id}\nevent: {kind}\ndata: {HttpProjection.Json(data)}\n\n", ct);
            await http.Response.Body.FlushAsync(ct);
        }
    }
}
