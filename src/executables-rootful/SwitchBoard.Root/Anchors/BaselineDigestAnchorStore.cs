using SwitchBoard.Kernel;
using SwitchBoard.Root.Ipc;
using SwitchBoard.Root.Layout;
using SwitchBoard.Root.MacOS.Native;
using SwitchBoard.Root.Storage;

namespace SwitchBoard.Root.Anchors;

public sealed record BaselineDigestAnchor(int SchemaVersion, string DigestSha256Hex, string ApprovedByCaller,
    DateTimeOffset ApprovedAtUtc);

public sealed class BaselineDigestAnchorStore(RootLayout layout, RootFilesystem files)
{
    private static bool ValidCaller(string caller) =>
        !string.IsNullOrWhiteSpace(caller) && caller.Length <= 128 && !caller.Any(char.IsControl);

    public BaselineDigestAnchor? Read()
    {
        var value = files.Read(layout.BaselineDigestPath, RootJsonContext.Default.BaselineDigestAnchor);
        if (value is not null && (value.SchemaVersion != 1 || !PrivateFiles.IsDigest(value.DigestSha256Hex) ||
            !ValidCaller(value.ApprovedByCaller) || value.ApprovedAtUtc.Offset != TimeSpan.Zero))
        {
            throw new InvalidDataException("Invalid baseline commitment.");
        }

        return value;
    }

    // SECURITY INVARIANT: INV-ROOT-ANCHORS
    // The coordinator supplies the authenticated operator identity, never a payload assertion.
    public UnitResult Approve(string digestSha256Hex, string approvedByCaller, DateTimeOffset atUtc)
    {
        if (!PrivateFiles.IsDigest(digestSha256Hex) || !ValidCaller(approvedByCaller))
        {
            return new InvalidValueError("A lowercase SHA-256 digest and an operator are required.");
        }

        try
        {
            files.Write(layout.BaselineDigestPath,
                new BaselineDigestAnchor(1, digestSha256Hex, approvedByCaller, atUtc.ToUniversalTime()),
                RootJsonContext.Default.BaselineDigestAnchor);
            return UnitResult.Success();
        }
        catch (Exception ex) when (PrivateFiles.IsStorageFailure(ex))
        {
            return new UnavailableError("Could not verify the baseline commitment.");
        }
    }
}
