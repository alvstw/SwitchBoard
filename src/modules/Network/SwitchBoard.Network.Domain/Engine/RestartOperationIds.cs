using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;

namespace SwitchBoard.Network.Domain.Engine;

/// <summary>A received broker identifier. This module never mints one.</summary>
public readonly record struct RestartRequestId
{
    private RestartRequestId(Guid value) => Value = value;

    public Guid Value { get; }

    public static Result<RestartRequestId, Error> Create(Guid value) =>
        RestartOperationIds.IsValid(value)
            ? new RestartRequestId(value)
            : new InvalidValueError("A Restart request identifier must be a nonempty UUIDv7.");
}

/// <summary>A received broker identifier, separate from a request attempt or an audit identity.</summary>
public readonly record struct RestartOperationId
{
    private RestartOperationId(Guid value) => Value = value;

    public Guid Value { get; }

    public static Result<RestartOperationId, Error> Create(Guid value) =>
        RestartOperationIds.IsValid(value)
            ? new RestartOperationId(value)
            : new InvalidValueError("A Restart operation identifier must be a nonempty UUIDv7.");
}

internal static class RestartOperationIds
{
    // SECURITY INVARIANT: structural correlation requires UUIDv7 with the RFC variant. This authenticates
    // no sender and establishes no broker custody, freshness or physical evidence.
    internal static bool IsValid(Guid value) => value != Guid.Empty && value.Version == 7 && (value.ToByteArray()[8] & 0xc0) == 0x80;
}
