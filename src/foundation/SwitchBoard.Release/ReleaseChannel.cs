using SwitchBoard.Kernel;

namespace SwitchBoard.Release;

public enum ReleaseChannel
{
    Stable = 1,
    Beta = 2,
    Alpha = 3,
}

public enum UpdateMode
{
    Disabled = 1,
    NotifyOnly = 2,
    DownloadAndNotify = 3,
    AutoApply = 4,
}

public static class ReleaseChannelPolicy
{
    public static bool Accepts(ReleaseChannel subscribedChannel, ReleaseVersion candidate) =>
        candidate.IsPublishable && subscribedChannel switch
        {
            ReleaseChannel.Stable => candidate.Stage == ReleaseStage.Stable,
            ReleaseChannel.Beta => candidate.Stage is ReleaseStage.Beta or ReleaseStage.Stable,
            ReleaseChannel.Alpha => candidate.Stage is ReleaseStage.Alpha or ReleaseStage.Beta or ReleaseStage.Stable,
            _ => false,
        };

    // SECURITY INVARIANT: INV-SIGNED-RELEASES. A valid signature alone cannot authorize a downgrade.
    public static UnitResult ValidateUpgradeEligibility(ReleaseVersion installed, ReleaseVersion candidate,
        ReleaseVersion oldestUpgradable, ReleaseChannel subscribedChannel)
    {
        if (installed.IsDevBuild || candidate.IsDevBuild || oldestUpgradable.IsDevBuild)
        {
            return new SecurityViolationError("Published channel upgrades cannot use development builds.");
        }

        if (!Accepts(subscribedChannel, candidate))
        {
            return new ForbiddenError("The subscribed channel does not allow this release.");
        }

        if (candidate <= installed)
        {
            return new BusinessRuleError("The upgrade must be newer than the installed release.");
        }

        if (installed < oldestUpgradable)
        {
            return new BusinessRuleError($"This upgrade requires an installed release of {oldestUpgradable} or later.");
        }

        return UnitResult.Success();
    }
}
