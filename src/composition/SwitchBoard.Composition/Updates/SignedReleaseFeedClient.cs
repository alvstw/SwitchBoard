using System.Globalization;
using System.Text;
using SwitchBoard.Kernel;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Release;

namespace SwitchBoard.Composition.Updates;

/// <summary>Inspects signed channel metadata only. No archive or installation capability.</summary>
internal sealed class SignedReleaseFeedClient : IUpdateFeedPort, IDisposable
{
    private readonly string _stateDirectoryPath;
    private readonly TimeProvider _clock;
    private readonly Result<ReleaseTrustRing> _trustRing;
    private readonly string? _requiredDownloadUrlPrefix;
    private readonly ReleaseFeedHttp _feed;
    private volatile UpdateStatusDto? _lastStatus;
    private long _highestSequence;
    private int _checking;

    internal SignedReleaseFeedClient(string stateDirectoryPath, TimeProvider clock,
        ReleaseTrustRing? overrideTrustRing = null, HttpMessageHandler? handler = null,
        string? requiredDownloadUrlPrefix = null)
    {
        _stateDirectoryPath = stateDirectoryPath;
        _clock = clock;
        _trustRing = overrideTrustRing is null ? PinnedReleaseTrust.CreateCompiledTrustRing() : overrideTrustRing;
        // A test fixture may omit the repository pin. Live discovery requires both independent pins.
        if (_trustRing.IsSuccess && (requiredDownloadUrlPrefix is null
            ? overrideTrustRing is null || handler is null
            : !requiredDownloadUrlPrefix.EndsWith("/releases/download/", StringComparison.Ordinal)))
        {
            _trustRing = new SecurityViolationError("The release download repository is not pinned.");
        }

        _requiredDownloadUrlPrefix = requiredDownloadUrlPrefix;
        _feed = new ReleaseFeedHttp(handler, clock);
    }

    internal static SignedReleaseFeedClient CreateForTesting(string stateDirectoryPath, TimeProvider clock,
        ReleaseTrustRing overrideTrustRing, HttpMessageHandler handler, string? requiredDownloadUrlPrefix = null) =>
        new(stateDirectoryPath, clock, overrideTrustRing, handler, requiredDownloadUrlPrefix);

    public ValueTask<Result<UpdateStatusDto>> GetStatusAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var status = _lastStatus ?? LocalStatus(ReleaseFeedState.Read(_stateDirectoryPath, _clock.GetUtcNow()));
        return ValueTask.FromResult(Result.Success(status));
    }

    public async ValueTask<Result<UpdateStatusDto>> CheckNowAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        // One writer owns both the observed sequence and the immutable status snapshot.
        if (Interlocked.Exchange(ref _checking, 1) != 0)
        {
            return new UnavailableError("A release feed check is already running.");
        }

        try
        {
            var now = _clock.GetUtcNow();
            var state = ReleaseFeedState.Read(_stateDirectoryPath, now);
            var local = LocalStatus(state) with { LastCheckedAtUtc = now };
            var result = await CheckAsync(state, local, cancellationToken);
            _lastStatus = result.IsSuccess ? result.Value : local with
            {
                LastCheckedAtUtc = _clock.GetUtcNow(),
                LastError = result.Error.Message,
            };
            return result;
        }
        finally
        {
            Volatile.Write(ref _checking, 0);
        }
    }

    private async ValueTask<Result<UpdateStatusDto>> CheckAsync(ReleaseFeedState state, UpdateStatusDto local,
        CancellationToken cancellationToken)
    {
        if (state.Error is not null)
        {
            return state.Error;
        }

        var policy = state.Policy;
        if (policy.Mode == UpdateMode.Disabled || policy.FeedBaseUrl is null)
        {
            return local with
            {
                LastError = policy.Mode == UpdateMode.Disabled
                    ? "Update checks are disabled by policy."
                    : "No release feed URL is configured.",
            };
        }

        if (_trustRing.IsFailure)
        {
            return _trustRing.Error;
        }

        _highestSequence = Math.Max(_highestSequence, state.LastManifestSequence ?? 0);
        var verified = await _feed.FetchAsync(policy.FeedBaseUrl, policy.Channel, _trustRing.Value, cancellationToken);
        if (!verified.TryGetValue(out var manifest))
        {
            return verified.Error is InvalidValueError invalid ? new ValidationFailedError(invalid.Message) : verified.Error;
        }

        // SECURITY INVARIANT: INV-SIGNED-RELEASES. Channel fields are mandatory even on first discovery.
        // Only a signature over the original bytes AND a fresh channel document can set either flag.
        if (manifest.ManifestSequence is not { } sequence || manifest.ExpiresAtUtc is null ||
            manifest.Artifacts.Any(static artifact => artifact.DownloadUrl is null))
        {
            return new SecurityViolationError("A signed channel requires a sequence, expiry and every artifact download URL.");
        }

        var now = _clock.GetUtcNow();
        if (manifest.ValidateChannelFreshness(now, _highestSequence, _requiredDownloadUrlPrefix).TryGetError(out var failure))
        {
            return failure;
        }

        // SECURITY INVARIANT: INV-SIGNED-RELEASES. An untrusted feed serving a higher-sequence manifest
        // from an ineligible channel (e.g. Alpha on a Stable subscriber) must never poison _highestSequence.
        if (!ReleaseChannelPolicy.Accepts(policy.Channel, manifest.Version))
        {
            return new SecurityViolationError("The signed channel manifest is not eligible for the configured update channel.");
        }

        _highestSequence = sequence;
        var eligible = state.Installed is { } installed &&
            ReleaseChannelPolicy.ValidateUpgradeEligibility(installed, manifest.Version,
                manifest.OldestUpgradable, policy.Channel).IsSuccess;
        return local with
        {
            AvailableVersion = manifest.Version.ToString(),
            AvailableChannel = manifest.Channel.ToString(),
            SignatureVerified = true,
            UpdateEligible = eligible,
            ReleaseNotesSummary = PlainText(manifest.ReleaseNotesSummary),
            ManifestSequence = sequence,
            ExpiresAtUtc = manifest.ExpiresAtUtc,
            LastCheckedAtUtc = now,
        };
    }

    private static UpdateStatusDto LocalStatus(ReleaseFeedState state) => new(
        state.Policy.Channel.ToString(), state.Policy.Mode.ToString(), state.Policy.FeedBaseUrl,
        state.Installed?.ToString(), AvailableVersion: null, AvailableChannel: null, SignatureVerified: false,
        UpdateEligible: false, ReleaseNotesSummary: null, ManifestSequence: null, ExpiresAtUtc: null,
        LastCheckedAtUtc: null, LastError: state.Error?.Message);

    private static string? PlainText(string? notes)
    {
        if (notes is null)
        {
            return null;
        }

        const int limit = 2048;
        var text = new StringBuilder(Math.Min(notes.Length, limit));
        foreach (var rune in notes.EnumerateRunes())
        {
            if (text.Length + rune.Utf16SequenceLength > limit)
            {
                break;
            }

            if (Rune.GetUnicodeCategory(rune) is UnicodeCategory.Control or UnicodeCategory.Format
                or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator)
            {
                text.Append(' ');
            }
            else
            {
                text.Append(rune);
            }
        }

        return text.ToString().Trim();
    }

    public void Dispose() => _feed.Dispose();
}
