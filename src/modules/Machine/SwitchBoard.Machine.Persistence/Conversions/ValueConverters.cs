using Microsoft.EntityFrameworkCore.Storage.ValueConversion;

namespace SwitchBoard.Machine.Persistence.Conversions;

/// <summary>
/// Stores instants as UTC milliseconds since the Unix epoch, as the platform's tables do. SQLite has no instant
/// type, and an integer keeps ordering and range filters correct inside the database.
/// </summary>
internal sealed class UnixMillisecondsConverter() : ValueConverter<DateTimeOffset, long>(
    value => value.ToUnixTimeMilliseconds(),
    value => DateTimeOffset.FromUnixTimeMilliseconds(value));
