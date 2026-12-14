using SwitchBoard.Kernel;
using SwitchBoard.Root.Ipc;
using SwitchBoard.Root.Layout;
using SwitchBoard.Root.MacOS.Native;
using SwitchBoard.Root.Storage;

namespace SwitchBoard.Root.Anchors;

public sealed record AuditTipAnchor(int SchemaVersion, long Sequence, string TipSha256Hex, DateTimeOffset UpdatedAtUtc);

public sealed class AuditTipAnchorStore(RootLayout layout, RootFilesystem files)
{
    private readonly Lock _gate = new();

    public AuditTipAnchor? Read()
    {
        var tip = files.Read(layout.AuditTipPath, RootJsonContext.Default.AuditTipAnchor);
        if (tip is not null && (tip.SchemaVersion != 1 || tip.Sequence < 1 ||
            !PrivateFiles.IsDigest(tip.TipSha256Hex) || tip.UpdatedAtUtc.Offset != TimeSpan.Zero))
        {
            throw new InvalidDataException("Invalid audit commitment.");
        }

        return tip;
    }

    private static readonly string GenesisHash = new('0', 64);

    // SECURITY INVARIANT: INV-ROOT-ANCHORS
    // One writer compares both the chain position (requiring genesis sequence == 1 and exact 64-zero hash)
    // and the previous commitment before replacing it.
    public UnitResult Advance(long nextSequence, string expectedPreviousHashHex, string newTipHashHex, DateTimeOffset atUtc)
    {
        if (nextSequence < 1 || !PrivateFiles.IsDigest(newTipHashHex) || !PrivateFiles.IsDigest(expectedPreviousHashHex))
        {
            return new InvalidValueError("Expected a positive sequence and lowercase SHA-256 digests.");
        }

        lock (_gate)
        {
            try
            {
                var current = Read();
                if (current is null)
                {
                    if (nextSequence != 1)
                    {
                        return new ConflictError("Genesis audit commitment must start at sequence 1.");
                    }

                    if (!string.Equals(expectedPreviousHashHex, GenesisHash, StringComparison.Ordinal))
                    {
                        return new SecurityViolationError("The previous audit commitment does not match genesis.");
                    }
                }
                else
                {
                    if (current.Sequence == long.MaxValue || nextSequence != current.Sequence + 1)
                    {
                        return new ConflictError("Audit sequence is stale or has a gap.");
                    }

                    if (!string.Equals(expectedPreviousHashHex, current.TipSha256Hex, StringComparison.Ordinal))
                    {
                        return new SecurityViolationError("The previous audit commitment does not match.");
                    }
                }

                files.Write(layout.AuditTipPath, new AuditTipAnchor(1, nextSequence, newTipHashHex, atUtc.ToUniversalTime()),
                    RootJsonContext.Default.AuditTipAnchor);
                return UnitResult.Success();
            }
            catch (Exception ex) when (PrivateFiles.IsStorageFailure(ex))
            {
                return new UnavailableError("Could not verify the audit commitment.");
            }
        }
    }
}
