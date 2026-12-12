using System.Diagnostics.CodeAnalysis;
using SwitchBoard.Kernel;

namespace SwitchBoard.Release;

public enum EngineBinarySource
{
    Bundled = 1,
    AdminOverride = 2,
}

public enum EngineUpgradeAction
{
    UpgradeBundled = 1,
    PreserveAdminOverride = 2,
    BlockIncompatibleOverride = 3,
}

public sealed record EngineBinaryState
{
    private EngineBinaryState(EngineBinarySource source, string pinnedSha256Hex, string versionLabel,
        string bundledVersionAtSet, DateTimeOffset setAtUtc)
    {
        Source = source;
        PinnedSha256Hex = pinnedSha256Hex;
        VersionLabel = versionLabel;
        BundledVersionAtSet = bundledVersionAtSet;
        SetAtUtc = setAtUtc.ToUniversalTime();
    }

    public EngineBinarySource Source { get; }
    public string PinnedSha256Hex { get; }
    public string VersionLabel { get; }
    public string BundledVersionAtSet { get; }
    public DateTimeOffset SetAtUtc { get; }

    public static Result<EngineBinaryState> Create(EngineBinarySource source, string? pinnedSha256Hex,
        string? versionLabel, string? bundledVersionAtSet, DateTimeOffset setAtUtc)
    {
        if (!Enum.IsDefined(source))
        {
            return new InvalidValueError("The engine binary source is unknown.");
        }

        // SECURITY INVARIANT: INV-ENGINE-PINNED. Both binary sources require an explicit pin.
        if (!ReleaseFields.IsSha256(pinnedSha256Hex))
        {
            return new InvalidValueError("The engine binary pin must contain 64 lowercase hexadecimal digits.");
        }

        if (!ReleaseFields.IsVersionLabel(versionLabel) || !ReleaseFields.IsVersionLabel(bundledVersionAtSet))
        {
            return new InvalidValueError("Engine versions must contain 1 to 64 characters without control characters.");
        }

        return new EngineBinaryState(source, pinnedSha256Hex, versionLabel, bundledVersionAtSet, setAtUtc);
    }
}

internal static class ReleaseFields
{
    internal static bool IsSha256([NotNullWhen(true)] string? value) =>
        value is { Length: 64 } && value.All(char.IsAsciiHexDigitLower);

    internal static bool IsVersionLabel([NotNullWhen(true)] string? value) =>
        value is { Length: >= 1 and <= 64 } && !value.Any(char.IsControl);
}

public sealed record EngineUpgradeEvaluation(EngineUpgradeAction Action, string Reason);

public static class EngineUpgradePolicy
{
    public static EngineUpgradeEvaluation Evaluate(EngineBinaryState? currentState, string targetBundledEngineVersion,
        bool resetEngineBinaryFlag, bool isUnattendedAutoApply, bool activeConfigCompatibleWithTargetEngine)
    {
        if (!activeConfigCompatibleWithTargetEngine)
        {
            return new(EngineUpgradeAction.BlockIncompatibleOverride,
                "The target engine failed the compatibility check against the active configuration.");
        }

        if (currentState is null || currentState.Source == EngineBinarySource.Bundled || resetEngineBinaryFlag)
        {
            return new(EngineUpgradeAction.UpgradeBundled, "Use the bundled engine from the new release.");
        }

        // SECURITY INVARIANT: INV-SIGNED-RELEASES. A changed bundle needs administrator review with an override.
        if (isUnattendedAutoApply &&
            !string.Equals(currentState.BundledVersionAtSet, targetBundledEngineVersion, StringComparison.Ordinal))
        {
            return new(EngineUpgradeAction.BlockIncompatibleOverride,
                "The bundled engine version changed. Review the administrator override before upgrading manually.");
        }

        return new(EngineUpgradeAction.PreserveAdminOverride,
            "The administrator override will remain active in place of the bundled engine.");
    }
}
