using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using CSharpFunctionalExtensions;
using SwitchBoard.Domain.Engine;
using SwitchBoard.Engine.Mihomo.Payloads;
using SwitchBoard.Shared.Results;

namespace SwitchBoard.Engine.Mihomo;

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
    public Task<Result<VersionPayload, Error>> GetVersionAsync(CancellationToken cancellationToken) =>
        GetAsync("version", MihomoJsonContext.Default.VersionPayload, cancellationToken);

    public Task<Result<ConfigPayload, Error>> GetConfigAsync(CancellationToken cancellationToken) =>
        GetAsync("configs", MihomoJsonContext.Default.ConfigPayload, cancellationToken);

    public Task<Result<ProxiesPayload, Error>> GetProxiesAsync(CancellationToken cancellationToken) =>
        GetAsync("proxies", MihomoJsonContext.Default.ProxiesPayload, cancellationToken);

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

    private async Task<Result<TPayload, Error>> GetAsync<TPayload>(
        string path,
        JsonTypeInfo<TPayload> typeInfo,
        CancellationToken cancellationToken)
        where TPayload : class
    {
        var sent = await SendAsync(
            () => http.GetAsync(path, HttpCompletionOption.ResponseContentRead, cancellationToken),
            cancellationToken);
        if (!sent.TryGetValue(out var response, out var error))
        {
            return error;
        }

        using (response)
        {
            var usable = CheckUsable(response);
            if (usable.IsFailure)
            {
                return usable.Error;
            }

            try
            {
                var payload = await response.Content.ReadFromJsonAsync(typeInfo, cancellationToken);
                return payload is null
                    ? new EngineUnavailableError("The engine returned an empty response.")
                    : payload;
            }
            catch (JsonException)
            {
                return new EngineUnavailableError("The engine returned a response SwitchBoard could not read.");
            }
        }
    }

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
