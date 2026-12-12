using SwitchBoard.Kernel;

namespace SwitchBoard.Release;

public sealed record UpdatePolicy
{
    private UpdatePolicy(ReleaseChannel channel, UpdateMode mode, DateTimeOffset updatedAtUtc, string? feedBaseUrl)
    {
        Channel = channel;
        Mode = mode;
        UpdatedAtUtc = updatedAtUtc.ToUniversalTime();
        FeedBaseUrl = feedBaseUrl;
    }

    public ReleaseChannel Channel { get; }
    public UpdateMode Mode { get; }
    public DateTimeOffset UpdatedAtUtc { get; }
    public string? FeedBaseUrl { get; }

    public static UpdatePolicy CreateDefault(DateTimeOffset atUtc) =>
        new(ReleaseChannel.Stable, UpdateMode.DownloadAndNotify, atUtc, null);

    public static Result<UpdatePolicy> Create(ReleaseChannel channel, UpdateMode mode, DateTimeOffset updatedAtUtc,
        string? feedBaseUrl = null)
    {
        if (!Enum.IsDefined(channel) || !Enum.IsDefined(mode))
        {
            return new InvalidValueError("The update channel or mode is unknown.");
        }

        if (feedBaseUrl is not null && !IsAllowedFeedBaseUrl(feedBaseUrl))
        {
            return new InvalidValueError("Use a clean HTTPS feed URL with a DNS hostname and no credentials, query or fragment.");
        }

        return new UpdatePolicy(channel, mode, updatedAtUtc, feedBaseUrl?.TrimEnd('/'));
    }

    // SECURITY INVARIANT: INV-SIGNED-RELEASES. Check the original path before URI normalization hides traversal.
    private static bool IsAllowedFeedBaseUrl(string value)
    {
        const string scheme = "https://";
        if (value.Length > 256 || !value.StartsWith(scheme, StringComparison.OrdinalIgnoreCase) ||
            value.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)) ||
            !Uri.TryCreate(value, UriKind.Absolute, out var uri) || !uri.IsWellFormedOriginalString() ||
            uri.Scheme != Uri.UriSchemeHttps || !uri.IsDefaultPort || uri.UserInfo.Length != 0 ||
            uri.Query.Length != 0 || uri.Fragment.Length != 0 || uri.HostNameType != UriHostNameType.Dns)
        {
            return false;
        }

        string host;
        try
        {
            host = uri.IdnHost.TrimEnd('.');
        }
        catch (UriFormatException)
        {
            return false;
        }

        if (!host.Contains('.') || Uri.CheckHostName(host) != UriHostNameType.Dns ||
            host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase) ||
            host.Split('.').Any(label => label.EndsWith('-') || label.Contains('_')))
        {
            return false;
        }

        var pathStart = value.IndexOf('/', scheme.Length);
        var authority = pathStart < 0 ? value[scheme.Length..] : value[scheme.Length..pathStart];
        var path = pathStart < 0 ? "" : Uri.UnescapeDataString(value[pathStart..]);
        return !authority.Contains('@') && !path.Contains("..", StringComparison.Ordinal) &&
            !path.Contains("//", StringComparison.Ordinal) && !path.Contains('\\');
    }
}

public sealed record UpdatePolicyDocument(int SchemaVersion, ReleaseChannel Channel, UpdateMode Mode,
    DateTimeOffset UpdatedAtUtc, string? FeedBaseUrl = null)
{
    public Result<UpdatePolicy> ToPolicy()
    {
        if (SchemaVersion != 1 || UpdatedAtUtc.Offset != TimeSpan.Zero)
        {
            return new InvalidValueError("The update policy requires schema version 1 and a UTC timestamp.");
        }

        return UpdatePolicy.Create(Channel, Mode, UpdatedAtUtc, FeedBaseUrl);
    }
}
