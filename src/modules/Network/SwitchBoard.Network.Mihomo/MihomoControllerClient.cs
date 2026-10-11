using System.Net.Http.Headers;

namespace SwitchBoard.Network.Mihomo;

/// <summary>
/// The one HTTP client that reaches the engine's controller with its address and its secret. One is made for
/// the life of the program; its connections are renewed by the handler beneath it.
/// </summary>
// SECURITY INVARIANT: this client is made here and held by this adapter alone. It is not registered with the
// HTTP client factory. There, any code in the process could ask for it by a name, with no private type to
// name and no socket of its own to open, and send the controller a call that MihomoApiClient, the allowlist,
// does not have.
internal sealed class MihomoControllerClient : IDisposable
{
    /// <summary>
    /// The most the client takes of any answer. The proxy listing carries per-member delay history, so it is
    /// much larger than the fields SwitchBoard reads. <see cref="MihomoApiClient"/> reads each answer against a
    /// size of its own, none larger than this; this is what holds for a call that reads no answer at all.
    /// </summary>
    internal const long MaxResponseBytes = 16 * 1024 * 1024;

    public MihomoControllerClient(MihomoControllerAddress address, MihomoOptions options)
    {
        // SECURITY INVARIANT: every answer of the controller's is bounded in size and in time, here, on the one
        // client there is. Left alone, a client takes two gigabytes of an answer and waits a hundred seconds.
        Http = new HttpClient(MihomoServiceCollectionExtensions.CreateHandler(address), disposeHandler: true)
        {
            BaseAddress = address.BaseAddress,
            Timeout = TimeSpan.FromSeconds(options.TimeoutSeconds),
            MaxResponseContentBufferSize = MaxResponseBytes,
        };

        if (!string.IsNullOrEmpty(options.Secret))
        {
            Http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", options.Secret);
        }
    }

    public HttpClient Http { get; }

    public void Dispose() => Http.Dispose();
}
