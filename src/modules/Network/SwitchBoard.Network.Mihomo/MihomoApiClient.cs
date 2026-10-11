using System.Buffers;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Mihomo.Payloads;

namespace SwitchBoard.Network.Mihomo;

/// <summary>
/// The complete set of controller calls SwitchBoard makes. Every call answers with a result: an engine that
/// cannot be reached or understood is an expected condition here, not an exception.
/// </summary>
// SECURITY INVARIANT: this class is an allowlist. The controller can also replace the engine's binary
// (/upgrade), re-execute it (/restart), and load arbitrary configuration (PUT /configs); none of those are
// reachable from here, and there is no method that forwards a caller-chosen path. Adding a call is a security
// decision: record it in local/design/security.md first.
internal sealed class MihomoApiClient(HttpClient http)
{
    /// <summary>What is said of an answer that came and is not JSON SwitchBoard reads, wherever that is found out.</summary>
    internal const string CouldNotBeRead = "The engine returned a response SwitchBoard could not read.";

    // SECURITY INVARIANT: every answer that is read has a size of its own, and one byte more is an engine that
    // is unavailable. Each is as small as what the engine can answer on that path allows, so that the path that
    // answers with a line cannot be made to hand over megabytes.

    /// <summary>
    /// How much of <c>/version</c> is read. hub/route/server.go, version(): two fields, and the version is the
    /// name of a build, some forty bytes in all. This is a hundred times that.
    /// </summary>
    internal const int MaxVersionBytes = 4 * 1024;

    /// <summary>
    /// How much of <c>/configs</c> is read. hub/route/configs.go, getConfigs(): one config.General, a fixed set of
    /// fields that comes to about 1.5 KiB. What grows in it is what a configuration lists: the tunnel's routes
    /// and what it leaves out, the sources that are let in or refused, the users, and the keys of a server. A
    /// tunnel that lists every route of a country, some sixteen thousand prefixes, comes to about 350 KiB.
    /// </summary>
    internal const int MaxSettingsBytes = 1024 * 1024;

    /// <summary>
    /// How much of <c>/rules</c> and of <c>/proxies</c> is read. A rule comes to about 230 bytes as the engine
    /// writes it, and a proxy to a kilobyte or two with the history of its delays, so this is some seventy
    /// thousand rules or ten thousand proxies. It is the size the client refuses anything beyond.
    /// </summary>
    internal const int MaxListBytes = (int)MihomoControllerClient.MaxResponseBytes;

    /// <summary>
    /// How much room is made for an answer at first, while the controller has not said how long the answer is,
    /// which is how the engine sends whatever is longer than a couple of kilobytes. Most answers fit in it.
    /// </summary>
    private const int FirstPart = 64 * 1024;

    /// <summary>
    /// How much room is made at a time for an answer that goes on. Room is added and never made again larger:
    /// an answer costs its own size to hold, and not the sizes it grew through.
    /// </summary>
    private const int LargestPart = 1024 * 1024;

    public Task<Result<VersionPayload, Error>> GetVersionAsync(CancellationToken cancellationToken) =>
        GetAsync("version", MaxVersionBytes, MihomoJsonContext.Default.VersionPayload, cancellationToken);

    public Task<Result<ConfigPayload, Error>> GetConfigAsync(CancellationToken cancellationToken) =>
        GetAsync("configs", MaxSettingsBytes, MihomoJsonContext.Default.ConfigPayload, cancellationToken);

    public Task<Result<ProxiesPayload, Error>> GetProxiesAsync(CancellationToken cancellationToken) =>
        GetAsync("proxies", MaxListBytes, MihomoJsonContext.Default.ProxiesPayload, cancellationToken);

    // SECURITY INVARIANT: the leak audit reads, and nothing else. Its three calls are GETs to paths written
    // here, with nothing of a caller's in them and no body. Each answer has the bounds every answer has, its
    // size and the client's time, and the translator bounds how many rules, proxies, and members it reads. Of
    // the three only the rules are a call the daemon did not already make. The rules' other call, the one that
    // switches a rule off, is not in this class.
    //
    // Each answers with the bytes as they came, in the parts they were read into. No document is made of them
    // here: the translator reads the rules and the proxies from first byte to last, and keeps only what the
    // audit goes by.

    /// <summary>The engine's settings in force, whole, as the leak audit reads them. The same call as <see cref="GetConfigAsync"/>.</summary>
    /// <remarks>
    /// The answer can hold the keys of a server the engine runs. The translator reads such a value for whether
    /// it is set. Nothing of it goes into the reading, and nothing of it is returned or logged.
    /// </remarks>
    public Task<Result<ReadOnlySequence<byte>, Error>> ReadConfigAsync(CancellationToken cancellationToken) =>
        GetAsync("configs", MaxSettingsBytes, cancellationToken);

    /// <summary>The engine's rules, in its order, with whether each has been switched off. Only read.</summary>
    public Task<Result<ReadOnlySequence<byte>, Error>> ReadRulesAsync(CancellationToken cancellationToken) =>
        GetAsync("rules", MaxListBytes, cancellationToken);

    /// <summary>The engine's proxies, whole, as the leak audit reads them. The same call as <see cref="GetProxiesAsync"/>.</summary>
    public Task<Result<ReadOnlySequence<byte>, Error>> ReadProxiesAsync(CancellationToken cancellationToken) =>
        GetAsync("proxies", MaxListBytes, cancellationToken);

    /// <summary>
    /// Selects a member of a group. Succeeds with <c>true</c> when the engine adopted it and with <c>false</c>
    /// when the engine refused the selection.
    /// </summary>
    public async Task<Result<bool, Error>> SelectProxyAsync(string group, string proxy, CancellationToken cancellationToken)
    {
        // The group name is one path segment; escaping keeps a name such as "a/b" or "../x" from addressing
        // anything else on the controller.
        var path = $"proxies/{Uri.EscapeDataString(group)}";
        using var content = JsonContent.Create(
            new SelectProxyPayload { Name = proxy },
            MihomoJsonContext.Default.SelectProxyPayload);

        // Buffered first so the request goes out with a plain Content-Length instead of chunked encoding: the
        // simplest possible request for a root process to parse.
        await content.LoadIntoBufferAsync(cancellationToken);

        var sent = await SendAsync(() => http.PutAsync(path, content, cancellationToken), cancellationToken);
        if (!sent.TryGetValue(out var response, out var error))
        {
            return error;
        }

        using (response)
        {
            if (response.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.NotFound)
            {
                return false;
            }

            return CheckUsable(response).Map(() => true);
        }
    }

    /// <summary>
    /// Has the engine request one page through one of its proxies, or through its own direct connection, and
    /// say whether it came back. Succeeds with <c>true</c> when it did and with <c>false</c> when the engine
    /// says it did not; fails when the engine itself could not be asked, which says nothing about the proxy.
    /// </summary>
    /// <remarks>
    /// The engine notes the result in that proxy's latency history, as its own health checks do. Nothing else
    /// about the engine changes. The call that tests a whole group is deliberately not made: it also clears
    /// selections. See the allowlist in local/design/security.md.
    /// </remarks>
    public async Task<Result<bool, Error>> TestDelayAsync(string proxy, Uri page, TimeSpan patience, CancellationToken cancellationToken)
    {
        // SECURITY INVARIANT: a probe never changes where traffic leaves. One proxy is tested at a time, with
        // this call. The call that tests a whole group is not in this class and is never added for a probe: on
        // it the engine clears a selection that a person fixed.
        // The engine is told to give up a second before this client would, so that a slow page is the engine's
        // answer about the proxy and never looks like the engine not answering.
        var longest = http.Timeout - TimeSpan.FromSeconds(1);
        var milliseconds = (int)Math.Clamp((patience < longest ? patience : longest).TotalMilliseconds, 500, 30_000);

        // Each is one escaped segment or one escaped value: neither can address anything else on the controller.
        var path = $"proxies/{Uri.EscapeDataString(proxy)}/delay?url={Uri.EscapeDataString(page.AbsoluteUri)}&timeout={milliseconds}";

        var sent = await SendAsync(
            () => http.GetAsync(path, HttpCompletionOption.ResponseContentRead, cancellationToken),
            cancellationToken);
        if (!sent.TryGetValue(out var response, out var error))
        {
            return error;
        }

        using (response)
        {
            // What the engine answers when the page did not come back: the test failed, it timed out, or it
            // knows no proxy of that name. Each is an answer about the proxy.
            if (response.StatusCode is HttpStatusCode.ServiceUnavailable or HttpStatusCode.GatewayTimeout or HttpStatusCode.RequestTimeout or HttpStatusCode.NotFound)
            {
                return false;
            }

            return CheckUsable(response).Map(() => true);
        }
    }

    private async Task<Result<TPayload, Error>> GetAsync<TPayload>(
        string path,
        int mostBytes,
        JsonTypeInfo<TPayload> typeInfo,
        CancellationToken cancellationToken)
    {
        var read = await GetAsync(path, mostBytes, cancellationToken);
        if (!read.TryGetValue(out var answer, out var error))
        {
            return error;
        }

        try
        {
            var reader = new Utf8JsonReader(answer);
            var payload = JsonSerializer.Deserialize(ref reader, typeInfo);

            // Whatever follows the answer has to be nothing: the reader throws for anything else.
            while (reader.Read())
            {
            }

            return payload is null
                ? new EngineUnavailableError("The engine returned an empty response.")
                : payload;
        }
        catch (JsonException)
        {
            // Text that cannot be read, half of a pair of surrogates or bytes that are no UTF-8, ends here too.
            return new EngineUnavailableError(CouldNotBeRead);
        }
    }

    /// <summary>
    /// One answer as its bytes, which are UTF-8 and no more than its size. An answer that is refused, in another
    /// character set, too large, broken off, or not whole in time is an engine that is unavailable.
    /// </summary>
    private async Task<Result<ReadOnlySequence<byte>, Error>> GetAsync(string path, int mostBytes, CancellationToken cancellationToken)
    {
        // SECURITY INVARIANT: an answer is given the client's time to be whole, its last byte included. The
        // client's own deadline ends where an answer's headers are in, and this call reads on from there.
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(http.Timeout);

        try
        {
            using var response = await http.GetAsync(path, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            var usable = CheckUsable(response);
            if (usable.IsFailure)
            {
                return usable.Error;
            }

            // SECURITY INVARIANT: an answer is read as UTF-8, which is what the engine writes, and as nothing
            // else. No character set is looked up by a name the controller sent.
            if (!IsUtf8(response.Content.Headers.ContentType?.CharSet))
            {
                return new EngineUnavailableError("The engine answered in a character set SwitchBoard does not read.");
            }

            var declared = response.Content.Headers.ContentLength;
            if (declared > mostBytes)
            {
                return TooLarge();
            }

            await using var body = await response.Content.ReadAsStreamAsync(deadline.Token);
            return await ReadAsync(body, declared, mostBytes, deadline.Token) is { } answer ? answer : TooLarge();
        }
        catch (HttpRequestException)
        {
            return new EngineUnavailableError("The engine's controller could not be reached.");
        }
        catch (IOException)
        {
            return new EngineUnavailableError("The engine's controller broke off its answer.");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new EngineUnavailableError("The engine's controller did not answer in time.");
        }
    }

    /// <summary>
    /// The whole of an answer, in the parts it was read into, or null when it is longer than it may be. What
    /// arrives is counted, whatever was declared.
    /// </summary>
    private static async Task<ReadOnlySequence<byte>?> ReadAsync(Stream body, long? declared, int mostBytes, CancellationToken cancellationToken)
    {
        Part? first = null;
        Part? last = null;
        var total = 0L;
        var room = (int)Math.Clamp(declared ?? FirstPart, 1, mostBytes);
        while (true)
        {
            var part = new byte[room];
            var filled = 0;
            while (filled < part.Length)
            {
                var read = await body.ReadAsync(part.AsMemory(filled), cancellationToken);
                if (read == 0)
                {
                    break;
                }

                filled += read;
            }

            total += filled;
            if (total > mostBytes)
            {
                return null;
            }

            if (filled > 0)
            {
                last = new Part(part.AsMemory(0, filled), last);
                first ??= last;
            }

            if (filled < part.Length)
            {
                return first is null || last is null ? ReadOnlySequence<byte>.Empty : new ReadOnlySequence<byte>(first, 0, last, last.Memory.Length);
            }

            // Room for more, and never for more than one byte beyond what may come: that byte is what tells an
            // answer of exactly its size from one that is longer. An answer that has come to the length it
            // declared is only asked whether it has ended.
            room = total >= declared ? 1 : (int)Math.Min(Math.Min(room * 2L, LargestPart), mostBytes - total + 1);
        }
    }

    /// <summary>One part of an answer, after the parts before it.</summary>
    private sealed class Part : ReadOnlySequenceSegment<byte>
    {
        public Part(ReadOnlyMemory<byte> bytes, Part? after)
        {
            Memory = bytes;
            if (after is not null)
            {
                RunningIndex = after.RunningIndex + after.Memory.Length;
                after.Next = this;
            }
        }
    }

    private static bool IsUtf8(string? charset) =>
        string.IsNullOrEmpty(charset) || charset.AsSpan().Trim('"').Equals("utf-8", StringComparison.OrdinalIgnoreCase);

    private static EngineUnavailableError TooLarge() => new("The engine's controller answered with more than SwitchBoard reads.");

    private static async Task<Result<HttpResponseMessage, Error>> SendAsync(
        Func<Task<HttpResponseMessage>> send,
        CancellationToken cancellationToken)
    {
        try
        {
            return await send();
        }
        catch (HttpRequestException)
        {
            return new EngineUnavailableError("The engine's controller could not be reached.");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new EngineUnavailableError("The engine's controller did not answer in time.");
        }
    }

    // The controller's own error text is deliberately dropped: it can carry file paths from a root process.
    private static UnitResult<Error> CheckUsable(HttpResponseMessage response)
    {
        if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
        {
            return new EngineUnavailableError("The engine's controller rejected SwitchBoard's credentials.");
        }

        if (!response.IsSuccessStatusCode)
        {
            return new EngineUnavailableError($"The engine's controller answered with HTTP {(int)response.StatusCode}.");
        }

        return UnitResult.Success<Error>();
    }
}
