using Microsoft.EntityFrameworkCore.Storage.ValueConversion;
using SwitchBoard.Network.Domain.Connectivity;

namespace SwitchBoard.Network.Persistence.Conversions;

/// <summary>
/// Stores instants as UTC milliseconds since the Unix epoch, as the platform's tables do. SQLite has no instant
/// type, and an integer keeps ordering and range filters correct inside the database.
/// </summary>
internal sealed class UnixMillisecondsConverter() : ValueConverter<DateTimeOffset, long>(
    value => value.ToUnixTimeMilliseconds(),
    value => DateTimeOffset.FromUnixTimeMilliseconds(value));

internal sealed class RecoveryPolicyIdConverter() : ValueConverter<RecoveryPolicyId, int>(
    value => value.Value,
    value => new RecoveryPolicyId(value));
