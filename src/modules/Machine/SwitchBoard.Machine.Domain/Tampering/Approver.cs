using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Posture;

namespace SwitchBoard.Machine.Domain.Tampering;

/// <summary>Who approved a set, as the audit trail names them: a token's name, or the local operator.</summary>
public sealed record Approver
{
    private Approver(string value) => Value = value;

    public string Value { get; }

    /// <summary>
    /// Takes the name whoever sent the approval gave. It is cleaned and bounded as the audit trail does it, so
    /// that what the baseline says of who approved is no more than the audit trail says.
    /// </summary>
    public static Result<Approver, Error> Create(string? name)
    {
        var cleaned = Words.Clean(name ?? string.Empty, TamperingConsts.MaxApproverLength);
        return cleaned.Length > 0 ? new Approver(cleaned) : new InvalidValueError("Whoever approves has a name.");
    }

    public override string ToString() => Value;
}
