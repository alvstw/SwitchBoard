using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Internal.Posture;

namespace SwitchBoard.Machine.MacOS.Posture;

/// <summary>
/// System integrity protection, asked of the kernel in one call. The kernel answers with a set of flags, each
/// of which is one part of the protection switched off; no flag at all is the protection whole.
/// </summary>
/// <remarks>
/// Verified on macOS 27.0.1, as a standard account in a login session: the call answers, and it answers zero
/// on a Mac whose own tool says the protection is enabled. No Mac with a part switched off was at hand, so that
/// a flag means "off" rests on the kernel's own declaration of them and was not seen.
/// </remarks>
internal sealed class SystemIntegritySource(IntegrityConfigurationCall ask) : IProtectionSource
{
    internal const string Call = "csr_get_active_config";

    private static readonly SourcedProtection Answered = new(Protection.SystemIntegrityProtection, Call);

    public string Name => "system integrity protection";

    public IReadOnlyList<SourcedProtection> Answers { get; } = [Answered];

    public VerifiedVersions VerifiedOn { get; } = VerifiedVersions.Of("27.0.1", "27.0.1");

    public IReadOnlyList<Reading> Read(DateTimeOffset at) => SourceReadings.WhereItsCallsAre(Answers, at, () => Asked(at));

    private IReadOnlyList<Reading> Asked(DateTimeOffset at)
    {
        var answer = ask();
        if (answer.Failed)
        {
            return [SourceReadings.Unanswered(answer.Error).NotRead(Answered, at)];
        }

        // On only when nothing is switched off. A Mac with one part off is not "mostly protected": that part
        // is the one whoever switched it off wanted out of the way.
        return
        [
            answer.Value == 0
                ? Reading.Switched(Protection.SystemIntegrityProtection, on: true, Call, at, "Every part of it is enforced.")
                : Reading.Switched(Protection.SystemIntegrityProtection, on: false, Call, at, $"Parts of it are switched off: its configuration is 0x{answer.Value:X8}."),
        ];
    }
}
