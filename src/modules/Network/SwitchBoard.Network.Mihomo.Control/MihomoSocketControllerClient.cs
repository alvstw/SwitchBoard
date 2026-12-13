using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using System.Text.Unicode;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Internal.Engine;

namespace SwitchBoard.Network.Mihomo.Control;

public interface IRootEngineController : IEngineControllerGateway
{
    ValueTask<UnitResult> HotReloadActiveConfigAsync(string expectedActiveConfigPath, CancellationToken cancellationToken = default);

    ValueTask<Result<string?>> GetTunnelDeviceAsync(CancellationToken cancellationToken = default);

    async ValueTask<Result<IReadOnlyList<ProxyGroupSnapshot>>> GetProxyGroupSnapshotsAsync(
        CancellationToken cancellationToken = default)
    {
        var result = await ListProxyGroupsAsync(cancellationToken);
        if (result.IsFailure)
        {
            return result.Error;
        }

        return result.Value
            .Select(static pair => new ProxyGroupSnapshot(pair.Key, "Selector", SelectedNow: null, pair.Value))
            .ToArray();
    }
}

public sealed record ProxyGroupSnapshot(string Name, string Type, string? SelectedNow, IReadOnlyList<string> Members);

public sealed class MihomoSocketControllerClient : IRootEngineController, IDisposable
{
    private const int SmallResponse = 16 * 1024;
    private const int ConfigsResponse = 64 * 1024;
    private const int ProxyResponse = 1024 * 1024;
    private static readonly MihomoControlJsonContext Json = MihomoControlJsonContext.Default;
    private static readonly UnavailableError Unavailable = new("The engine controller did not return a valid response.");
    private readonly HttpClient _client;
    private readonly TimeSpan _requestTimeout;
    private readonly TimeProvider _timeProvider;

    public string ActiveConfigPath { get; }

    public MihomoSocketControllerClient(
        string socketPath,
        string activeConfigPath,
        TimeSpan? requestTimeout = null,
        TimeProvider? timeProvider = null)
    {
        _requestTimeout = requestTimeout ?? TimeSpan.FromSeconds(5);
        if (_requestTimeout <= TimeSpan.Zero || _requestTimeout > TimeSpan.FromSeconds(10))
        {
            throw new ArgumentOutOfRangeException(nameof(requestTimeout));
        }

        _timeProvider = timeProvider ?? TimeProvider.System;
        ActiveConfigPath = activeConfigPath;
        var endpoint = new UnixDomainSocketEndPoint(EngineFiles.RequirePath(socketPath));

        // SECURITY INVARIANT: INV-ROOT-CONTROLLER-ISOLATED
        // localhost supplies only the HTTP authority. No DNS, TCP, redirects, cookies or fallback transport.
        _client = new HttpClient(new SocketsHttpHandler
        {
            ConnectCallback = (_, token) => ConnectAsync(socketPath, endpoint, token),
            AllowAutoRedirect = false,
            UseProxy = false,
            UseCookies = false,
            ActivityHeadersPropagator = null,
            MaxResponseHeadersLength = 16,
            MaxResponseDrainSize = 0,
            MaxConnectionsPerServer = 4,
        })
        {
            BaseAddress = new Uri("http://localhost"),
            Timeout = Timeout.InfiniteTimeSpan,
        };
    }

    public async ValueTask<Result<string>> GetVersionAsync(CancellationToken cancellationToken = default)
    {
        var result = await GetAsync("/version", Json.VersionResponse, SmallResponse, _requestTimeout, cancellationToken);
        if (!result.TryGetValue(out var response))
        {
            return result.Error;
        }

        return IsVisible(response.Version) ? response.Version! : Unavailable;
    }

    public async ValueTask<Result<IReadOnlyDictionary<string, IReadOnlyList<string>>>> ListProxyGroupsAsync(
        CancellationToken cancellationToken = default)
    {
        var result = await GetProxyGroupSnapshotsAsync(cancellationToken);
        return result.Map<IReadOnlyDictionary<string, IReadOnlyList<string>>>(
            groups => groups.ToDictionary(group => group.Name, group => group.Members, StringComparer.Ordinal));
    }

    public async ValueTask<Result<IReadOnlyList<ProxyGroupSnapshot>>> GetProxyGroupSnapshotsAsync(
        CancellationToken cancellationToken = default)
    {
        var result = await GetAsync("/proxies", Json.ProxiesResponse, ProxyResponse, _requestTimeout, cancellationToken);
        if (!result.TryGetValue(out var response) || response.Proxies is null)
        {
            return Unavailable;
        }

        var groups = new List<ProxyGroupSnapshot>();
        foreach (var (name, entry) in response.Proxies)
        {
            if (entry is null)
            {
                return Unavailable;
            }

            if (entry.All is not { Length: > 0 } members)
            {
                continue;
            }

            if (groups.Count >= 256 || members.Length > 1024 || !IsVisible(name) || !IsVisible(entry.Type)
                || (!string.IsNullOrEmpty(entry.Now) && !IsVisible(entry.Now)) || !members.All(IsVisible))
            {
                return Unavailable;
            }

            groups.Add(new(name, entry.Type!, entry.Now, members));
        }

        return groups;
    }

    public async ValueTask<UnitResult> SelectProxyAsync(
        string groupName, string proxyName, CancellationToken cancellationToken = default)
    {
        if (!ValidName(groupName) || !ValidName(proxyName))
        {
            return new InvalidValueError("Invalid proxy group or member name.");
        }

        var body = JsonSerializer.SerializeToUtf8Bytes(new SelectRequest(proxyName), Json.SelectRequest);
        return await PutAsync($"/proxies/{Uri.EscapeDataString(groupName)}", body, true, cancellationToken);
    }

    public async ValueTask<Result<int>> TestSingleExitDelayAsync(
        string exitName, string testUrl, TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        if (!ValidName(exitName) || !SafeHttpUrl.Create(testUrl).TryGetValue(out var url)
            || !IsAllowedDelayTestUrl(url.Value)
            || timeout.TotalMilliseconds is < 500 or > 10_000)
        {
            return new InvalidValueError("Invalid exit name, test URL or delay timeout.");
        }

        // SECURITY INVARIANT: INV-ROOT-CONTROLLER-ISOLATED
        // An unprivileged caller cannot turn an exit probe into a group test or a direct request.
        var listing = await GetAsync("/proxies", Json.ProxiesResponse, ProxyResponse, _requestTimeout, cancellationToken);
        if (!listing.TryGetValue(out var response) || response.Proxies is null)
        {
            return Unavailable;
        }

        if (!response.Proxies.TryGetValue(exitName, out var entry))
        {
            return new NotFoundError("The requested exit does not exist.");
        }

        if (entry is not { All: null, Type: { } type }
            || type.ToUpperInvariant() is not ("SHADOWSOCKS" or "TROJAN" or "VMESS" or "VLESS" or "HYSTERIA2"
                or "WIREGUARD" or "SOCKS5" or "HTTP" or "TUIC"))
        {
            return new InvalidValueError("The delay target must be an individual exit.");
        }

        var ms = ((int)timeout.TotalMilliseconds).ToString(CultureInfo.InvariantCulture);
        var path = $"/proxies/{Uri.EscapeDataString(exitName)}/delay?timeout={ms}&url={Uri.EscapeDataString(url.Value)}";
        var result = await GetAsync(path, Json.DelayResponse, SmallResponse, timeout, cancellationToken);
        return result.TryGetValue(out var delay) && delay.Delay is >= 1 and <= 60_000 ? delay.Delay.Value : Unavailable;
    }

    public async ValueTask<UnitResult> HotReloadActiveConfigAsync(
        string expectedActiveConfigPath, CancellationToken cancellationToken = default)
    {
        // SECURITY INVARIANT: INV-ROOT-CONTROLLER-ISOLATED
        // Only the fixed Root-owned active path is serialized. No inline configuration or alternative path.
        if (!EngineFiles.IsCanonical(ActiveConfigPath)
            || !string.Equals(ActiveConfigPath, expectedActiveConfigPath, StringComparison.Ordinal))
        {
            return new InvalidValueError("Only the verified active configuration can be reloaded.");
        }

        var body = JsonSerializer.SerializeToUtf8Bytes(new ReloadRequest(ActiveConfigPath), Json.ReloadRequest);
        return await PutAsync("/configs?force=true", body, false, cancellationToken);
    }

    // SECURITY INVARIANT: INV-ROOT-CONTROLLER-ISOLATED & INV-GUARD-ROUTES-DISJOINT
    // Read-only 6th allowlisted controller call: extracts strictly tun.enable and tun.device (utun0..utun9999)
    // and discards all other fields so Root can kernel-verify the engine tunnel before installing /(k+1) split routes.
    public async ValueTask<Result<string?>> GetTunnelDeviceAsync(CancellationToken cancellationToken = default)
    {
        var result = await GetAsync("/configs", Json.ConfigsTunResponse, ConfigsResponse, _requestTimeout, cancellationToken);
        if (!result.TryGetValue(out var response))
        {
            return result.Error;
        }

        if (response.Tun is null || response.Tun.Enable != true)
        {
            return Result.Success<string?>(null);
        }

        return IsValidUtunName(response.Tun.Device) ? Result.Success<string?>(response.Tun.Device) : Unavailable;
    }

    private static bool IsValidUtunName(string? value)
    {
        if (value is null || value.Length is < 5 or > 8 || !value.StartsWith("utun", StringComparison.Ordinal))
        {
            return false;
        }

        var suffix = value.AsSpan(4);
        if (suffix.Length > 1 && suffix[0] == '0')
        {
            return false;
        }

        return !suffix.ContainsAnyExceptInRange('0', '9');
    }

    public void Dispose() => _client.Dispose();

    private static bool ValidName(string value) =>
        ProxyName.Create(value).TryGetValue(out var name) && name.Value == value && value != "."
        && !value.Contains('/') && !value.Contains('\\') && !value.Contains("..", StringComparison.Ordinal);

    private static bool IsAllowedDelayTestUrl(string value)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri))
        {
            return false;
        }

        var host = uri.DnsSafeHost.TrimEnd('.');
        if (string.IsNullOrEmpty(host)
            || host.Equals("localhost", StringComparison.OrdinalIgnoreCase)
            || host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (IPAddress.TryParse(host, out var ip))
        {
            if (ip.IsIPv4MappedToIPv6)
            {
                ip = ip.MapToIPv4();
            }

            if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) || ip.IsIPv6LinkLocal)
            {
                return false;
            }

            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                Span<byte> bytes = stackalloc byte[4];
                if (ip.TryWriteBytes(bytes, out _) && (bytes[0] is 0 or 127 || (bytes[0] == 169 && bytes[1] == 254)))
                {
                    return false;
                }
            }
        }

        return true;
    }

    private static bool IsVisible(string? value) =>
        !string.IsNullOrWhiteSpace(value) && value.Length <= 128
        && !value.Any(ch => char.GetUnicodeCategory(ch) is UnicodeCategory.Control or UnicodeCategory.Format
            or UnicodeCategory.Surrogate or UnicodeCategory.OtherNotAssigned or UnicodeCategory.PrivateUse
            or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator);

    private static async ValueTask<Stream> ConnectAsync(string socketPath, UnixDomainSocketEndPoint endpoint, CancellationToken token)
    {
        EngineFiles.CheckControllerSocket(socketPath);
        var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            await socket.ConnectAsync(endpoint, token);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private async ValueTask<Result<T>> GetAsync<T>(
        string path, JsonTypeInfo<T> type, int limit, TimeSpan timeout, CancellationToken token) where T : class
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        var response = await SendAsync(request, limit, timeout, false, token);
        if (!response.TryGetValue(out var bytes))
        {
            return response.Error;
        }

        try
        {
            if (!Utf8.IsValid(bytes))
            {
                return Unavailable;
            }

            ValidateFields(bytes);
            var result = JsonSerializer.Deserialize(bytes, type);
            return result is null ? Unavailable : result;
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            return Unavailable;
        }
    }

    private static void ValidateFields(ReadOnlySpan<byte> bytes)
    {
        var reader = new Utf8JsonReader(bytes, new JsonReaderOptions { MaxDepth = 8 });
        var objects = new Stack<HashSet<string>>();
        while (reader.Read())
        {
            switch (reader.TokenType)
            {
                case JsonTokenType.StartObject:
                    objects.Push(new(StringComparer.Ordinal));
                    break;
                case JsonTokenType.EndObject:
                    objects.Pop();
                    break;
                case JsonTokenType.PropertyName:
                    if (reader.ValueIsEscaped || !objects.Peek().Add(reader.GetString()!))
                    {
                        throw new JsonException();
                    }
                    break;
                case JsonTokenType.String:
                    _ = reader.GetString();
                    break;
            }
        }
    }

    private async ValueTask<UnitResult> PutAsync(string path, byte[] body, bool selection, CancellationToken token)
    {
        using var request = new HttpRequestMessage(HttpMethod.Put, path) { Content = new ByteArrayContent(body) };
        request.Content.Headers.ContentType = new("application/json");
        var result = await SendAsync(request, SmallResponse, _requestTimeout, selection, token);
        return result.IsSuccess ? UnitResult.Success() : result.Error;
    }

    private async ValueTask<Result<byte[]>> SendAsync(
        HttpRequestMessage request, int limit, TimeSpan timeout, bool selection, CancellationToken token)
    {
        request.Version = HttpVersion.Version11;
        request.VersionPolicy = HttpVersionPolicy.RequestVersionExact;
        using var deadline = new CancellationTokenSource(timeout, _timeProvider);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(token, deadline.Token);
        try
        {
            using var response = await _client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, linked.Token);
            if (!response.IsSuccessStatusCode)
            {
                return (selection, response.StatusCode) switch
                {
                    (true, HttpStatusCode.NotFound) => new NotFoundError("Proxy group or member not found."),
                    (true, HttpStatusCode.BadRequest) => new InvalidValueError("Proxy selection was refused."),
                    _ => Unavailable,
                };
            }

            if (response.Content.Headers.ContentType?.CharSet is { } charset
                && !charset.Trim('"').Equals("utf-8", StringComparison.OrdinalIgnoreCase))
            {
                return Unavailable;
            }

            await response.Content.LoadIntoBufferAsync(limit, linked.Token);
            return request.Method == HttpMethod.Put ? Array.Empty<byte>() : await response.Content.ReadAsByteArrayAsync(linked.Token);
        }
        catch (Exception error) when (error is HttpRequestException or IOException or SocketException or OperationCanceledException)
        {
            return Unavailable;
        }
    }
}
