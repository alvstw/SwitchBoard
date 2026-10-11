using System.Net;

namespace SwitchBoard.Network.MacOS;

/// <summary>
/// Asks for pages as a program on this machine would, over one way out: with no proxy at all, or through one
/// that is named. A page answers when a response with a 2xx status comes back for it. A probe makes its own and
/// holds it alone; it is not registered with the HTTP client factory or anywhere else it could be asked for.
/// </summary>
internal sealed class PageClient : IDisposable
{
    private readonly HttpClient _http;

    private PageClient(IWebProxy? proxy)
    {
        // The deadline is kept for each page where it is asked for, so the client has none of its own beside it.
        // No header of ours is added: a request names the page it is for and nothing about who sent it.
        _http = new HttpClient(CreateHandler(proxy), disposeHandler: true) { Timeout = Timeout.InfiniteTimeSpan };
    }

    /// <summary>With no proxy at all, so the request goes where the system routes it.</summary>
    public static PageClient Direct() => new(proxy: null);

    /// <summary>Through this HTTP proxy and no other way.</summary>
    public static PageClient Through(Uri proxy) => new(new WebProxy(proxy));

    internal static SocketsHttpHandler CreateHandler(IWebProxy? proxy) => new()
    {
        // Only the proxy that is named, and none when none is: never the system's or the environment's, which
        // would answer for a way out that is not the one asked about.
        UseProxy = proxy is not null,
        Proxy = proxy,

        // A redirect is the answer of something on the way, a captive portal for one, and not the page's.
        AllowAutoRedirect = false,
        UseCookies = false,

        // A fresh connection for every request. A connection kept from an earlier one can go on working after
        // the way it was made over has stopped, and would answer for it. Of the ways to have that, a lifetime
        // of zero is the one a page cannot see: the handler keeps no connection, where asking for each to be
        // closed would put a second header of ours on every request.
        PooledConnectionLifetime = TimeSpan.Zero,

        // The request says nothing of this process: no trace header is added when it is sent inside a trace.
        ActivityHeadersPropagator = null,
    };

    /// <summary>
    /// Whether any of the pages answers. The first is asked for alone. Only when it does not answer are the
    /// others asked for, together, so a way that works costs one request and one that does not is known after
    /// two deadlines, however many pages there are. Each request has the whole deadline to itself.
    /// </summary>
    public async Task<bool> AnyAnswersAsync(IReadOnlyList<string> pages, TimeSpan deadline, CancellationToken cancellationToken)
    {
        if (pages.Count == 0)
        {
            return false;
        }

        var first = await AnswersAsync(pages[0], deadline, cancellationToken);
        if (first || pages.Count == 1)
        {
            return first;
        }

        var others = await Task.WhenAll(pages.Skip(1).Select(page => AnswersAsync(page, deadline, cancellationToken)));
        return others.Any(answered => answered);
    }

    public void Dispose() => _http.Dispose();

    private async Task<bool> AnswersAsync(string page, TimeSpan deadline, CancellationToken cancellationToken)
    {
        // A page that is not written as somewhere a request can be sent does not answer. It is not guessed at.
        if (!Uri.TryCreate(page, UriKind.Absolute, out var address) || (address.Scheme != Uri.UriSchemeHttp && address.Scheme != Uri.UriSchemeHttps))
        {
            return false;
        }

        using var ours = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        ours.CancelAfter(deadline);
        try
        {
            // Only the status line is wanted. The response is let go as soon as its head has been read; its
            // body is never read, and the connection goes with it.
            using var request = new HttpRequestMessage(HttpMethod.Get, address);
            using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ours.Token);
            return response.IsSuccessStatusCode;
        }
        catch (HttpRequestException)
        {
            return false;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return false;
        }
    }
}
