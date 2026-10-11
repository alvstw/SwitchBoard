using CSharpFunctionalExtensions;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Internal.Posture;

namespace SwitchBoard.Machine.MacOS.Posture;

/// <summary>
/// Who administers this Mac: the accounts in its group of administrators, asked of the system in one call, and
/// believed only when the answer cannot be the flat file's.
/// </summary>
/// <remarks>
/// <para>
/// What the reading is: the group's own members by name, as macOS's directory service lists them. What it is
/// not: everyone who can administer this Mac. An account that is a member through another group that is itself
/// a member is not among them, and neither is one the directory service holds as a member by its identifier
/// alone, with no name in the list. The call gives names and nothing else, and the reading says so.
/// </para>
/// <para>
/// The call does not say who answered it. The system's library, whose source is public as Libinfo, asks in
/// turn: what it remembers, macOS's directory service, and last the flat file of groups (search_module.c). The
/// directory service's part answers "nothing" alike for a group that is not there and for a service that was
/// not reached, did not answer, or answered with an error (ds_module.c), and the library then goes on to the
/// flat file (file_module.c), which as macOS ships it names the system's own account for this group and nobody
/// else. The call returns success either way. A failure of the directory service would so read as a Mac with
/// one administrator. The directory service may also leave the members out of what it answers, and the call
/// then hands over a group with nobody in it.
/// </para>
/// <para>
/// The library remembers what it found, the flat file's answer as well (cache_module.c), and goes by that for
/// as long as the flat file is unchanged and few other groups are asked for. So after one failure the reading
/// may stay not read until the program is started again, though the directory service answers once more. That
/// is the price of this call: it has no way to be asked past what it remembers.
/// </para>
/// <para>
/// Verified on macOS 27.0.1, as a standard account in a login session: the call answers with the group and a
/// list of its members, and the flat file is there, is read through no link, and is lines of text as the
/// library reads them. macOS keeps the system's own account in the group, so the count includes it. That the
/// call falls back as described is the library's public source, read at its release Libinfo-600; the directory
/// service was not stopped to see it.
/// </para>
/// </remarks>
internal sealed class AdministratorsSource(GroupMembersCall ask, string flatFile) : IProtectionSource
{
    internal const string Group = "admin";
    internal const string Call = "getgrnam(\"" + Group + "\")";

    /// <summary>The flat file of groups, by the real names of its directories: /etc is a link.</summary>
    internal const string FlatFile = "/private/etc/group";

    private static readonly SourcedProtection Answered = new(Protection.Administrators, Call);

    public string Name => "the group of administrators";

    public IReadOnlyList<SourcedProtection> Answers { get; } = [Answered];

    public VerifiedVersions VerifiedOn { get; } = VerifiedVersions.Of("27.0.1", "27.0.1");

    public IReadOnlyList<Reading> Read(DateTimeOffset at) => SourceReadings.WhereItsCallsAre(Answers, at, () => Asked(at));

    private IReadOnlyList<Reading> Asked(DateTimeOffset at)
    {
        var answer = ask(Group);
        if (answer.Error == MacSystem.ResultTooLarge)
        {
            return [new SourceReadError(ReadFault.TooLarge, $"The group's names take more than the {MacSystem.MostGroupBytes} bytes that are read.").NotRead(Answered, at)];
        }

        if (answer.Failed)
        {
            return [SourceReadings.Unanswered(answer.Error).NotRead(Answered, at)];
        }

        var named = answer.Value;
        if (named is null)
        {
            return [new SourceReadError(ReadFault.NotThere, "This Mac has no group of that name.").NotRead(Answered, at)];
        }

        if (!Members(named).TryGetValue(out var members, out var refused))
        {
            return [refused.NotRead(Answered, at)];
        }

        if (NotTheDirectoryServices(members).TryGetValue(out var doubted))
        {
            return [doubted.NotRead(Answered, at)];
        }

        // The detail says how many, and never who: the names are for a caller that may see them. It ends on the
        // count, because whoever shows the names puts them after it, and it is short, because on a version of
        // macOS nobody verified the reading says that first and the two have to fit.
        var counted = members.Count == 1 ? "1 account" : $"{members.Count} accounts";
        return [Reading.OfMembers(Protection.Administrators, members, Call, at, $"Not counting members by nested group or by identifier alone, macOS's directory service names {counted} in the group.")];
    }

    // SECURITY INVARIANT: a list of administrators is answered only when it cannot be the flat file's. The call
    // falls back on that file, without saying so, when macOS's directory service does not answer, so an answer
    // is believed only on evidence that it did not: at least one account in it that the flat file does not
    // name for the group, which that file cannot have said. An answer that names nobody, or nobody but whom the
    // flat file names, is not read, and neither is any answer while the flat file cannot be read: it may be the
    // whole group, and that cannot be told.
    //
    // What this holds: a failure of the directory service is never read as a list. What it does not hold: that
    // a list is everyone who administers this Mac. It is the group's members by name. Whoever is a member
    // through a nested group, or by identifier alone, is not in it, and the reading's detail says so.
    private Maybe<SourceReadError> NotTheDirectoryServices(IReadOnlyList<AccountName> members)
    {
        if (members.Count == 0)
        {
            return new SourceReadError(ReadFault.NotAPlainValue, "The call answered with a group that has nobody in it, which is what it hands over when macOS's directory service leaves the members out. It is not taken for a Mac that nobody administers.");
        }

        var fallback = FlatGroupFile.NamedIn(flatFile, Group);
        if (fallback.IsFailure)
        {
            return new SourceReadError(fallback.Error.Fault, $"Whether macOS's directory service gave the answer could not be told: the flat file of groups, which the call falls back on, was not read. {fallback.Error.Message}");
        }

        return members.All(member => fallback.Value.Contains(member.Value))
            ? new SourceReadError(ReadFault.NotAPlainValue, "The answer names nobody the flat file of groups does not name, which is what the call answers when macOS's directory service does not. Whether it is the whole group cannot be told.")
            : Maybe<SourceReadError>.None;
    }

    // What the system says is input: more members than a reading holds, or a name that is none, and the group
    // is not read. It is never read in part: a list of administrators with one left out would be believed.
    private static Result<IReadOnlyList<AccountName>, SourceReadError> Members(IReadOnlyList<string> named)
    {
        if (named.Count > PostureConsts.MostMembers)
        {
            return new SourceReadError(ReadFault.TooManyValues, $"The group has more than the {PostureConsts.MostMembers} members that are read.");
        }

        var members = new SortedSet<AccountName>();
        foreach (var name in named)
        {
            if (!AccountName.Create(name).TryGetValue(out var member))
            {
                return new SourceReadError(ReadFault.NotAPlainValue, "A member's name is not one an account can have.");
            }

            members.Add(member);
        }

        return members.ToList();
    }
}
