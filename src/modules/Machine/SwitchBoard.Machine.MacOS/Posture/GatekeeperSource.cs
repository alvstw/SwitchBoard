using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Internal.Posture;

namespace SwitchBoard.Machine.MacOS.Posture;

/// <summary>Gatekeeper, asked of the kernel as one of its named values: a number that is 1 or 0.</summary>
/// <remarks>
/// Verified on macOS 27.0.1 and re-verified on macOS 27.3.1, as a standard account in a login session: the value is there, is four bytes, and
/// is 1 on a Mac whose own tool says assessments are enabled. The name is not a documented one, which is why
/// any answer but 0 or 1 is not understood, and a Mac that does not have the name is not read.
/// </remarks>
internal sealed class GatekeeperSource(IRunningMacOsVersionProvider versionProvider, KernelValueCall ask)
    : ProtectionSource(versionProvider, Protection.Gatekeeper, GatekeeperSource.Call)
{
    internal const string ValueName = "security.mac.asp.policy.gatekeeper_enabled";
    internal const string Call = "sysctl " + ValueName;

    public override VerifiedVersions VerifiedOn { get; } = VerifiedVersions.Of("27", "27");

    protected override Result<PostureReading> Read(DateTimeOffset at)
    {
        var answer = ask(ValueName, sizeof(int));
        if (answer.Failed)
        {
            return SourceReadings.Unanswered(answer.Error);
        }

        if (answer.Value.Length != sizeof(int))
        {
            return new SourceReadError(ReadFault.NotAPlainValue, $"The kernel answered with {answer.Value.Length} bytes, and not the number it was when this was verified.");
        }

        return BitConverter.ToInt32(answer.Value) switch
        {
            1 => PostureReading.Switched(Protection.Gatekeeper, on: true, Call, at, "A program is checked before it is first run."),
            0 => PostureReading.Switched(Protection.Gatekeeper, on: false, Call, at, "A program is run without being checked first."),
            var other => new SourceReadError(ReadFault.NotAPlainValue, $"The kernel answered {other}, which is neither 0 nor 1."),
        };
    }
}
