using System.Buffers.Text;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using SwitchBoard.Kernel;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Contracts.Access;

namespace SwitchBoard.Platform.Application.Access;

public sealed class BrowserSessionService(TimeProvider clock)
{
    public const int MaxPendingNonces = 64;
    public const int MaxSessions = 64;
    private static readonly TimeSpan NonceLifetime = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan SessionLifetime = TimeSpan.FromHours(12);
    private readonly Lock _gate = new();
    private readonly Dictionary<string, (ActorDto Actor, long Start)> _nonces = new(StringComparer.Ordinal);
    private readonly Dictionary<string, (BrowserSessionDto Session, long Start)> _sessions = new(StringComparer.Ordinal);

    public Result<IssuedLoginNonceDto> IssueLoginNonce(ActorDto actor)
    {
        ArgumentNullException.ThrowIfNull(actor);
        if (!Enum.IsDefined(actor.Permission) || !Enum.IsDefined(actor.Kind))
        {
            return new InvalidValueError("Unknown actor or access permission.");
        }

        lock (_gate)
        {
            // SECURITY INVARIANT: INV-AUTH-NONCE-MONOTONIC
            // Only the digest survives issuance. UTC expiry is for display only.
            var start = clock.GetTimestamp();
            foreach (var (digest, pending) in _nonces)
            {
                if (clock.GetElapsedTime(pending.Start, start) >= NonceLifetime)
                {
                    _nonces.Remove(digest);
                }
            }

            if (_nonces.Count >= MaxPendingNonces)
            {
                return new UnavailableError("Too many pending logins.");
            }

            var nonce = AccessSecrets.Generate();
            _nonces.Add(AccessSecrets.Hash(nonce), (actor, start));
            return new IssuedLoginNonceDto(nonce, clock.GetUtcNow() + NonceLifetime);
        }
    }

    public Result<BrowserSessionDto> ExchangeLoginNonce(string nonce)
    {
        if (nonce is not { Length: AccessSecrets.Length })
        {
            return InvalidNonce();
        }

        var digest = AccessSecrets.Hash(nonce);
        lock (_gate)
        {
            // SECURITY INVARIANT: INV-SESSION-NONCE
            // Remove and check under one lock, even if session admission then fails.
            var start = clock.GetTimestamp();
            if (!_nonces.Remove(digest, out var pending) || clock.GetElapsedTime(pending.Start, start) >= NonceLifetime)
            {
                return InvalidNonce();
            }

            foreach (var (id, active) in _sessions)
            {
                if (clock.GetElapsedTime(active.Start, start) >= SessionLifetime)
                {
                    _sessions.Remove(id);
                }
            }

            if (_sessions.Count >= MaxSessions)
            {
                return new UnavailableError("Too many browser sessions.");
            }

            var now = clock.GetUtcNow();
            var session = new BrowserSessionDto(AccessSecrets.Generate(), AccessSecrets.Generate(),
                pending.Actor, now, now + SessionLifetime);
            _sessions.Add(session.SessionId, (session, start));
            return session;
        }
    }

    public Result<BrowserSessionDto> GetSession(string sessionId)
    {
        lock (_gate)
        {
            if (sessionId is { Length: AccessSecrets.Length } && _sessions.TryGetValue(sessionId, out var active))
            {
                // An absolute lifetime also bounds idle time. A read never extends either.
                if (clock.GetElapsedTime(active.Start) < SessionLifetime)
                {
                    return active.Session;
                }

                _sessions.Remove(sessionId);
            }

            return new UnauthorizedError("A valid browser session is required.");
        }
    }

    public UnitResult LogoutSession(string sessionId)
    {
        lock (_gate)
        {
            if (sessionId is { Length: AccessSecrets.Length })
            {
                _sessions.Remove(sessionId);
            }

            return UnitResult.Success();
        }
    }

    public bool ValidateCsrf(string sessionId, string providedCsrfToken)
    {
        var session = GetSession(sessionId);
        return session.IsSuccess && providedCsrfToken is { Length: AccessSecrets.Length }
            && AccessSecrets.EqualsFixedTime(session.Value.CsrfToken, providedCsrfToken);
    }

    private static UnauthorizedError InvalidNonce() => new("A valid login nonce is required.");
}

internal static class AccessSecrets
{
    internal const int Length = 43;

    internal static string Generate() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));

    internal static string Hash(string value) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(value)));

    internal static bool EqualsFixedTime(string left, string right) =>
        CryptographicOperations.FixedTimeEquals(MemoryMarshal.AsBytes(left.AsSpan()), MemoryMarshal.AsBytes(right.AsSpan()));
}
