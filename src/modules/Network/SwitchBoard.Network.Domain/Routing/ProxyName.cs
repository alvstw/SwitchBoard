using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Routing;

namespace SwitchBoard.Network.Domain.Routing;

/// <summary>
/// The name by which the engine knows a proxy or a proxy group. Groups can be members of other groups, so both
/// share one name space. The value is kept exactly as given: it must match the engine's name character for
/// character.
/// </summary>
public sealed record ProxyName : IComparable<ProxyName>
{
    private ProxyName(string value) => Value = value;

    public string Value { get; }

    // Ordinal, like every other comparison of engine names: no culture may decide that two names are the same.
    public int CompareTo(ProxyName? other) => string.CompareOrdinal(Value, other?.Value);

    public static Result<ProxyName, Error> Create(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > ProxyNameConsts.MaxLength)
        {
            return new InvalidValueError(
                $"A proxy name must be between 1 and {ProxyNameConsts.MaxLength} characters and not blank.");
        }

        if (value.Any(char.IsControl))
        {
            return new InvalidValueError("A proxy name must not contain control characters.");
        }

        return new ProxyName(value);
    }

    public override string ToString() => Value;
}
