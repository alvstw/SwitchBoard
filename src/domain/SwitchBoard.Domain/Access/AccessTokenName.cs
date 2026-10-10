using CSharpFunctionalExtensions;
using SwitchBoard.Domain.Shared.Access;
using SwitchBoard.Shared.Results;

namespace SwitchBoard.Domain.Access;

/// <summary>The label an operator gives a token so it can be recognised in listings and audit records.</summary>
public sealed record AccessTokenName
{
    private AccessTokenName(string value) => Value = value;

    public string Value { get; }

    public static Result<AccessTokenName, Error> Create(string? value)
    {
        var trimmed = value?.Trim() ?? string.Empty;
        if (trimmed.Length is 0 or > AccessTokenConsts.MaxNameLength)
        {
            return new InvalidValueError(
                $"An access token name must be between 1 and {AccessTokenConsts.MaxNameLength} characters.");
        }

        if (trimmed.Any(char.IsControl))
        {
            return new InvalidValueError("An access token name must not contain control characters.");
        }

        return new AccessTokenName(trimmed);
    }

    public override string ToString() => Value;
}
