using System.Text;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Internal.Configuration;

namespace SwitchBoard.Network.Application.Configuration;

// Bind before restoring the aggregate because a remote provider cannot exist without its reference.
internal sealed class SecretChanges(NetworkConfiguration? active, IReadOnlyList<SecretChangeDto> changes, TimeProvider clock)
{
    internal Dictionary<Guid, string> Payloads { get; } = [];

    internal static UnitResult Validate(IReadOnlyList<SecretChangeDto> changes)
    {
        if (changes.Count > NetworkLimits.MaxExits + NetworkLimits.MaxProxyProviders + NetworkLimits.MaxRuleProviders)
            return new InvalidValueError("Too many secret changes.");
        var owners = new HashSet<(SecretOwnerKind, Guid)>();
        foreach (var change in changes)
        {
            if (change is null || !Enum.IsDefined(change.Action) || !Enum.IsDefined(change.OwnerKind)
                || !owners.Add((change.OwnerKind, change.OwnerId)))
                return new InvalidValueError("Expected one valid change per secret owner.");
            if (change.Action == SecretChangeAction.Replace
                ? string.IsNullOrWhiteSpace(change.PayloadJson) || Encoding.UTF8.GetByteCount(change.PayloadJson) > 16_384
                : change.PayloadJson is not null)
                return new InvalidValueError("Only replacement accepts a nonempty secret payload up to 16384 bytes.");
        }
        return UnitResult.Success();
    }

    internal UnitResult Bind(ConfigSnapshot snapshot)
    {
        if (snapshot.Exits.Length > NetworkLimits.MaxExits || snapshot.ProxyProviders.Length > NetworkLimits.MaxProxyProviders
            || snapshot.RuleProviders.Length > NetworkLimits.MaxRuleProviders)
            return new InvalidValueError("Secret owner count exceeds configuration limits.");

        var pending = changes.ToDictionary(c => (c.OwnerKind, c.OwnerId));
        // SECURITY INVARIANT: INV-SECRETS-ISOLATED
        // A retained reference comes from the active owner, never from a caller-supplied opaque ID.
        Result<Guid?> BindOwner(SecretOwnerKind kind, Guid id, Guid? submitted, Guid? previous, bool optional)
        {
            if (!pending.Remove((kind, id), out var change))
            {
                if (submitted.HasValue && submitted != previous)
                    return new InvalidValueError("Secret reference does not belong to the active owner.");
                return previous is null && !optional ? new InvalidValueError("This owner requires a secret.") : previous;
            }
            switch (change.Action)
            {
                case SecretChangeAction.Keep:
                    return previous is null && !optional ? new InvalidValueError("No active secret to retain.") : previous;
                case SecretChangeAction.Remove:
                    return optional ? (Guid?)null : new InvalidValueError("This owner requires a secret.");
                case SecretChangeAction.Replace:
                    var reference = SecretReference.New(clock);
                    Payloads.Add(reference.Value, change.PayloadJson!);
                    return reference.Value;
                default:
                    return new InvalidValueError("Unknown secret action.");
            }
        }

        for (var i = 0; i < snapshot.Exits.Length; i++)
        {
            var exit = snapshot.Exits[i];
            if (exit is null) return new InvalidValueError("Invalid exit.");
            var previous = active?.Exits.FirstOrDefault(e => e.Id == exit.Id)?.SecretRef;
            var bound = BindOwner(SecretOwnerKind.Exit, exit.Id, exit.SecretId, previous?.Value,
                exit.Protocol is ExitProtocol.Socks5 or ExitProtocol.Http);
            if (bound.IsFailure) return bound.Error;
            snapshot.Exits[i] = exit with { SecretId = bound.Value };
        }
        for (var i = 0; i < snapshot.ProxyProviders.Length; i++)
        {
            var provider = snapshot.ProxyProviders[i];
            if (provider is null) return new InvalidValueError("Invalid proxy provider.");
            var previous = active?.ProxyProviders.FirstOrDefault(p => p.Id == provider.Id)?.RemoteUrlSecretRef;
            var bound = BindOwner(SecretOwnerKind.ProxyProvider, provider.Id, provider.SecretId, previous?.Value,
                provider.SourceKind == ProviderSourceKind.LocalFile);
            if (bound.IsFailure) return bound.Error;
            snapshot.ProxyProviders[i] = provider with { SecretId = bound.Value };
        }
        for (var i = 0; i < snapshot.RuleProviders.Length; i++)
        {
            var provider = snapshot.RuleProviders[i];
            if (provider is null) return new InvalidValueError("Invalid rule provider.");
            var previous = active?.RuleProviders.FirstOrDefault(p => p.Id == provider.Id)?.RemoteUrlSecretRef;
            var bound = BindOwner(SecretOwnerKind.RuleProvider, provider.Id, provider.SecretId, previous?.Value,
                provider.SourceKind == ProviderSourceKind.LocalFile);
            if (bound.IsFailure) return bound.Error;
            snapshot.RuleProviders[i] = provider with { SecretId = bound.Value };
        }
        return pending.Count == 0 ? UnitResult.Success() : new InvalidValueError("Secret owner is absent from the candidate.");
    }
}
