using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;

namespace SwitchBoard.Network.Domain.Configuration;

/// <summary>
/// Closed protocol-typed secret material resolved out-of-band for an <see cref="ExitSpec"/>.
/// Never serialized into canonical configuration snapshots or returned over HTTPS.
/// </summary>
// SECURITY INVARIANT: INV-SECRETS-ISOLATED
// Keeps exit credentials validated by protocol and prevents secret bytes from leaking through ToString().
public sealed record ExitSecretMaterial
{
    public const int MaxPrimarySecretLength = 4096;
    public const int MaxWireGuardKeyLength = 128;

    public ExitProtocol Protocol { get; }

    public string Primary { get; }

    public string? PreSharedKey { get; }

    private ExitSecretMaterial(ExitProtocol protocol, string primary, string? preSharedKey)
    {
        Protocol = protocol;
        Primary = primary;
        PreSharedKey = preSharedKey;
    }

    public static Result<ExitSecretMaterial> Create(
        ExitProtocol protocol,
        string? primary,
        string? preSharedKey = null)
    {
        if (!Enum.IsDefined(protocol))
        {
            return new InvalidValueError("Unsupported exit protocol.", nameof(protocol));
        }

        if (protocol == ExitProtocol.WireGuard)
        {
            if (!DomainTextRules.IsSafeToken(primary, MaxWireGuardKeyLength))
            {
                return new InvalidValueError(
                    "WireGuard private key must be a non-blank token of 1..128 safe characters.",
                    nameof(primary));
            }
        }
        else if (!DomainTextRules.IsBoundedVisibleText(primary, MaxPrimarySecretLength))
        {
            return new InvalidValueError(
                "Exit credential must be non-empty safe text up to 4096 characters.",
                nameof(primary));
        }

        if (preSharedKey is not null)
        {
            if (protocol != ExitProtocol.WireGuard)
            {
                return new InvalidValueError(
                    "Pre-shared key is only supported for WireGuard exits.",
                    nameof(preSharedKey));
            }

            if (!DomainTextRules.IsSafeToken(preSharedKey, MaxWireGuardKeyLength))
            {
                return new InvalidValueError(
                    "WireGuard pre-shared key must be a non-blank token of 1..128 safe characters.",
                    nameof(preSharedKey));
            }
        }

        return new ExitSecretMaterial(protocol, primary!, preSharedKey);
    }

    public override string ToString() => $"ExitSecretMaterial({Protocol}, [redacted])";
}
