using SwitchBoard.Kernel;
using SwitchBoard.Release;
using SwitchBoard.Root.Ipc;
using SwitchBoard.Root.Layout;
using SwitchBoard.Root.MacOS.Native;
using SwitchBoard.Root.Storage;

namespace SwitchBoard.Root.Updates;

public sealed record VerifiedUpdateHandoff(ReleaseVersion TargetVersion, ReleaseArtifactRecord Artifact, long? ManifestSequence);
internal sealed record EngineBinaryDocument(int SchemaVersion, EngineBinarySource Source, string PinnedSha256Hex,
    string VersionLabel, string BundledVersionAtSet, DateTimeOffset SetAtUtc);
internal sealed record ReleaseSlot(string Version, ReleaseArtifactRecord Artifact, EngineBinaryDocument Engine);
internal sealed record ReleaseState(int SchemaVersion, ReleaseSlot Current, ReleaseSlot? Previous,
    DateTimeOffset InstalledAtUtc, long? LastManifestSequence = null);

public sealed class DetachedUpdaterVerifier(RootLayout layout, RootFilesystem files, TimeProvider clock,
    ReleaseTrustRing? testRing = null, string? requiredDownloadUrlPrefix = null)
{
    private readonly string _requiredDownloadUrlPrefix = requiredDownloadUrlPrefix ?? PinnedReleaseTrust.DefaultDownloadUrlPrefix;

    // SECURITY INVARIANT: INV-SIGNED-RELEASES
    // This is an offline eligibility decision only. It grants no approval to activate the release.
    public Result<VerifiedUpdateHandoff> Verify(ReadOnlySpan<byte> manifestBytes, ReadOnlySpan<byte> signatureBytes,
        string runtimeIdentifier)
    {
        try
        {
            var state = files.ReadGroupReadable(layout.ReleaseStatePath, RootJsonContext.Default.ReleaseState);
            var policy = files.ReadGroupReadable(layout.UpdatePolicyPath, ReleaseJsonContext.Default.UpdatePolicyDocument);
            if (state is not { SchemaVersion: 1 } || state.LastManifestSequence is <= 0 ||
                state.InstalledAtUtc.Offset != TimeSpan.Zero || state.Current.Artifact.RuntimeIdentifier != runtimeIdentifier ||
                !ReleaseVersion.Parse(state.Current.Version).TryGetValue(out var installed) || !installed.IsPublishable ||
                policy is null || !policy.ToPolicy().TryGetValue(out var updatePolicy))
            {
                return new SecurityViolationError("Installed release or update policy unavailable.");
            }

            return Verify(manifestBytes, signatureBytes, runtimeIdentifier, updatePolicy, installed, state.LastManifestSequence);
        }
        catch (Exception ex) when (PrivateFiles.IsStorageFailure(ex))
        {
            return new SecurityViolationError("Cannot establish installed release or policy.");
        }
    }

    internal Result<VerifiedUpdateHandoff> Verify(ReadOnlySpan<byte> manifestBytes, ReadOnlySpan<byte> signatureBytes,
        string runtimeIdentifier, UpdatePolicy policy, ReleaseVersion installed, long? lastObservedSequence)
    {
        Result<ReleaseTrustRing> trust = testRing is not null && layout.IsSandbox && files.IsSandbox
            ? testRing : PinnedReleaseTrust.CreateCompiledTrustRing();
        if (trust.IsFailure)
        {
            return trust.Error;
        }

        var verified = ReleaseSignatureVerifier.VerifyManifest(manifestBytes, signatureBytes, trust.Value);
        if (!verified.TryGetValue(out var manifest))
        {
            return verified.Error;
        }

        // SECURITY INVARIANT: INV-SIGNED-RELEASES
        // Detached update handoff requires mandatory channel freshness fields and pinned download origins.
        if (manifest.ManifestSequence is null || manifest.ExpiresAtUtc is null ||
            manifest.Artifacts.Any(static artifact => artifact.DownloadUrl is null))
        {
            return new SecurityViolationError("Detached update verification requires a sequence, expiry, and pinned artifact download URLs.");
        }

        if (manifest.ValidateChannelFreshness(clock.GetUtcNow(), lastObservedSequence, _requiredDownloadUrlPrefix).TryGetError(out var freshness))
        {
            return freshness;
        }

        if (policy.Mode == UpdateMode.Disabled || !ReleaseChannelPolicy.Accepts(policy.Channel, manifest.Version))
        {
            return new ForbiddenError("Update policy refuses this release.");
        }

        if (ReleaseChannelPolicy.ValidateUpgradeEligibility(installed, manifest.Version, manifest.OldestUpgradable,
            policy.Channel).TryGetError(out var eligibility))
        {
            return eligibility;
        }

        return manifest.TryGetArtifact(runtimeIdentifier, out var artifact)
            ? new VerifiedUpdateHandoff(manifest.Version, artifact, manifest.ManifestSequence)
            : new NotFoundError("The signed release has no artifact for this Mac.");
    }
}
