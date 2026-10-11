namespace SwitchBoard.Installer.Steps;

/// <summary>What the machine looks like with respect to one step.</summary>
public abstract record StepState
{
    /// <summary>Nothing to do: the machine is already as the step wants it.</summary>
    public sealed record Satisfied : StepState;

    /// <summary>The step would change something; <paramref name="Change"/> says what.</summary>
    public sealed record Needed(string Change) : StepState;

    /// <summary>The step cannot be carried out, and the installation must not continue.</summary>
    public sealed record Blocked(string Reason) : StepState;

    public static StepState Ok { get; } = new Satisfied();
}

/// <summary>
/// One thing an installation makes true. A step can always say whether it is already true, which is what makes a
/// plan possible before anything is done and makes running the installer twice harmless.
/// </summary>
public interface IStep
{
    string Title { get; }

    StepState Check(InstallContext context);

    void Apply(InstallContext context);
}
