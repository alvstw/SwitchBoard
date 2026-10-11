using Microsoft.EntityFrameworkCore.Storage.ValueConversion;
using SwitchBoard.Platform.Domain.Access;
using SwitchBoard.Platform.Domain.Audit;

namespace SwitchBoard.Platform.Persistence.Conversions;

/// <summary>
/// Stores instants as UTC milliseconds since the Unix epoch. SQLite has no instant type, and an integer keeps
/// ordering and range filters correct inside the database.
/// </summary>
internal sealed class UnixMillisecondsConverter() : ValueConverter<DateTimeOffset, long>(
    value => value.ToUnixTimeMilliseconds(),
    value => DateTimeOffset.FromUnixTimeMilliseconds(value));

internal sealed class AccessTokenIdConverter() : ValueConverter<AccessTokenId, Guid>(
    value => value.Value,
    value => new AccessTokenId(value));

internal sealed class ControlAuditEntryIdConverter() : ValueConverter<ControlAuditEntryId, Guid>(
    value => value.Value,
    value => new ControlAuditEntryId(value));

// A stored name was valid when it was written, so one that no longer parses means the store is corrupt; that
// is an exception, not a result.
internal sealed class AccessTokenNameConverter() : ValueConverter<AccessTokenName, string>(
    value => value.Value,
    value => AccessTokenName.Create(value).Value);

internal sealed class SecretDigestConverter() : ValueConverter<SecretDigest, byte[]>(
    value => value.ToArray(),
    value => SecretDigest.FromBytes(value));
