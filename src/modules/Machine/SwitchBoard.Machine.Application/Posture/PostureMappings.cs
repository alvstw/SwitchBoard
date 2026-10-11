using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;

namespace SwitchBoard.Machine.Application.Posture;

internal static class PostureMappings
{
    public static PostureDto ToDto(this MachinePosture posture, bool withMemberNames) =>
        new(posture.AsOf, [.. posture.Readings.Select(reading => reading.ToDto(withMemberNames))]);

    // SECURITY INVARIANT: who belongs to a group leaves the module only when the message says whoever asked may
    // see it. Otherwise the answer says how many there are and names nobody: not in the list of names, and not
    // in the detail, which never holds a name. Who administers a Mac is the first thing an opponent wants to
    // know of it.
    //
    // SECURITY INVARIANT: how a reading stands and whether it is verified are the model's, and are answered as
    // the model has them. Nothing here works either out again: an unverified reading is answered as the model
    // says it stands, which is never protected.
    private static ProtectionReadingDto ToDto(this Reading reading, bool withMemberNames)
    {
        var hasMembers = reading.State == ReadingState.Members;
        return new ProtectionReadingDto(
            reading.Protection,
            reading.Facts.Name,
            reading.Facts.Sense,
            reading.State,
            reading.Standing,
            reading.Source,
            reading.At,
            reading.Detail,
            reading.NotReadBecause,
            reading.Version?.Value,
            hasMembers ? reading.Members.Count : null,
            hasMembers && withMemberNames ? [.. reading.Members.Select(member => member.Value)] : null,
            reading.Verified,
            reading.VerifiedOn?.ToString());
    }
}
