using SwitchBoard.Kernel;

namespace SwitchBoard.Release;

public static class PinnedReleaseTrust
{
    // Phase 4 supplies the production P-384 SPKI public keys at build time.
    private const string? ActiveKeyId = null;
    private const string? ActivePublicKeyPem = null;
    private const string? NextKeyId = null;
    private const string? NextPublicKeyPem = null;

    public static bool IsConfigured =>
        !string.IsNullOrWhiteSpace(ActiveKeyId) && !string.IsNullOrWhiteSpace(ActivePublicKeyPem);

    // SECURITY INVARIANT: INV-SIGNED-RELEASES. A release directory cannot supply its own trust anchors.
    public static Result<ReleaseTrustRing> CreateCompiledTrustRing() => IsConfigured
        ? CreatePinnedTrustRing(ActiveKeyId, ActivePublicKeyPem, NextKeyId, NextPublicKeyPem)
        : new SecurityViolationError("Production release signing public keys are not yet compiled into this build.");

    public static Result<ReleaseTrustRing> CreatePinnedTrustRing(string? activeKeyId, string? activePublicKeyPem,
        string? nextKeyId = null, string? nextPublicKeyPem = null)
    {
        if (activeKeyId is null || activePublicKeyPem is null)
        {
            return new InvalidValueError("The active signing key requires an identifier and a public key.");
        }

        var active = ReleaseSigningPublicKey.CreateFromPem(activeKeyId, activePublicKeyPem);
        if (active.IsFailure)
        {
            return active.Error;
        }

        if (nextKeyId is null && nextPublicKeyPem is null)
        {
            return ReleaseTrustRing.Create(active.Value);
        }

        if (nextKeyId is null || nextPublicKeyPem is null)
        {
            return new InvalidValueError("The next signing key requires both an identifier and a public key.");
        }

        return ReleaseSigningPublicKey.CreateFromPem(nextKeyId, nextPublicKeyPem)
            .Bind(next => ReleaseTrustRing.Create(active.Value, next));
    }
}
