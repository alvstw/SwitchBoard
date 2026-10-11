using SwitchBoard.Installer.Launchd;
using SwitchBoard.Output;

namespace SwitchBoard.Installer.Steps;

/// <summary>
/// Keeps what the installed release is started with, before the job definitions of another release replace
/// it. It comes before the steps that write them.
/// </summary>
internal sealed class KeptDefinitionsStep : IStep
{
    public string Title => "What the installed release is started with is kept, so that 'rollback' puts it back with the release";

    public StepState Check(InstallContext context)
    {
        // Only when another release is about to take the installed one's place. Kept once, it is not kept
        // again: a run that stopped after it wrote new job definitions must not take those for the old ones.
        if (context.ReadRecord() is not { } installed
            || context.Manifest is not { } offered
            || installed.Version == offered.Version
            || KeptDefinitions.Has(context, installed.Version)
            || !KeptDefinitions.AnyInPlace(context))
        {
            return StepState.Ok;
        }

        return KeptDefinitions.Refusal(context) is { } refusal
            ? new StepState.Blocked(refusal)
            : new StepState.Needed($"keep the job definitions and the command of release {installed.Version} in {context.Layout.KeptDefinitionsOf(installed.Version)}");
    }

    public void Apply(InstallContext context) => KeptDefinitions.Keep(context, context.ReadRecord()!.Version);
}

/// <summary>
/// Deletes what was kept for a release that can no longer be gone back to. Like the releases themselves, it
/// is kept for the one before and for no other, and it goes in the run that stops using it.
/// </summary>
internal sealed class RetainedDefinitionsStep : IStep
{
    public string Title => "What a release was started with is kept for the release before, and for no other";

    public StepState Check(InstallContext context) =>
        Unused(context) is { Count: > 0 } unused
            ? new StepState.Needed($"delete {string.Join(", ", unused.Select(context.Layout.KeptDefinitionsOf))}: 'rollback' goes back one release, and to nothing older")
            : StepState.Ok;

    public void Apply(InstallContext context)
    {
        foreach (var directory in Unused(context).Select(context.Layout.KeptDefinitionsOf))
        {
            context.System.Delete(directory);
            context.Output.Line($"    Removed {directory}.");
        }
    }

    private static IReadOnlyList<string> Unused(InstallContext context) =>
        context.Manifest is { } manifest
            ? KeptDefinitions.Others(context, RecordStep.ReleaseBefore(context.ReadRecord(), manifest.Version))
            : [];
}
