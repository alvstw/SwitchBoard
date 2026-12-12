using SwitchBoard.Kernel;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;

namespace SwitchBoard.Network.Http;

/// <summary>Checks HTTPS reachability without using the system proxy or following redirects.</summary>
public sealed class HttpsDirectPathProbe : IDirectPathProbe, IDisposable
{
    private const int MaxEndpoints = 8;
    private static readonly Uri[] DefaultEndpoints =
    [
        new("https://1.1.1.1/"),
        new("https://www.apple.com/library/test/success.html"),
    ];

    private readonly Uri[] _endpoints;
    private readonly HttpClient _client;

    public HttpsDirectPathProbe(IEnumerable<Uri>? endpoints = null)
        : this(OutboundAddressPolicy.CreateHandler(), endpoints)
    {
    }

    internal HttpsDirectPathProbe(HttpMessageHandler handler, IEnumerable<Uri>? endpoints = null)
    {
        _client = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
        _endpoints = (endpoints ?? DefaultEndpoints).Take(MaxEndpoints + 1).ToArray();
    }

    public async ValueTask<Result<ProbeOutcome>> ProbeDirectPathAsync(
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        if (cancellationToken.IsCancellationRequested || _endpoints.Length is 0 or > MaxEndpoints
            || _endpoints.Any(static uri => !OutboundAddressPolicy.IsAllowed(uri) || uri.Port != 443))
        {
            return ProbeOutcome.Inconclusive;
        }

        if (timeout.TotalMilliseconds is <= 0 or > uint.MaxValue - 1)
        {
            return ProbeOutcome.Down;
        }

        // A slow endpoint must not consume the time available to every other endpoint.
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(timeout);
        var pending = _endpoints.Select(uri => AnswersAsync(uri, deadline.Token)).ToList();
        try
        {
            while (pending.Count > 0)
            {
                var completed = await Task.WhenAny(pending).WaitAsync(deadline.Token);
                pending.Remove(completed);
                if (await completed && !deadline.IsCancellationRequested)
                {
                    await deadline.CancelAsync();
                    return ProbeOutcome.Up;
                }
            }
        }
        catch (OperationCanceledException)
        {
            // A caller cancellation is not evidence of a path failure.
        }

        return cancellationToken.IsCancellationRequested ? ProbeOutcome.Inconclusive : ProbeOutcome.Down;
    }

    private async Task<bool> AnswersAsync(Uri endpoint, CancellationToken token)
    {
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Head, endpoint);
            using var response = await _client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token);
            return (int)response.StatusCode is >= 200 and < 400;
        }
        catch (Exception)
        {
            // Nothing thrown by a probe transport can establish reachability.
            return false;
        }
    }

    public void Dispose() => _client.Dispose();
}
