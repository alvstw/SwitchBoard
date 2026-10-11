using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Internal.Posture;

namespace SwitchBoard.Machine.MacOS.Posture;

/// <summary>How a source says that it could not read: the one way every source of this adapter does it.</summary>
internal static class SourceReadings
{
    // SECURITY INVARIANT: whatever stops a source from being read becomes a reading that is not read, with the
    // reason. No source turns a refusal, a missing file, or a value it does not understand into on or off.
    public static Reading NotRead(this SourceReadError error, SourcedProtection protection, DateTimeOffset at) =>
        Reading.NotRead(protection.Protection, error.Why, protection.Source, at, error.Message);

    /// <summary>The same failure for each of several protections that one unreadable thing answers for.</summary>
    public static IReadOnlyList<Reading> NotRead(this SourceReadError error, IEnumerable<SourcedProtection> protections, DateTimeOffset at) =>
        [.. protections.Select(protection => error.NotRead(protection, at))];

    /// <summary>
    /// Reads, on a macOS that may not have what the source reads by. Every source reads through this, so that a
    /// call that is gone, or a library, is answered for in one way by all of them.
    /// </summary>
    // SECURITY INVARIANT: a source is asked on every version of macOS, the ones nobody verified it on as well.
    // There a call it reads by may not be there, or the library the call is in, and the runtime says so by
    // throwing as the call is made. That is something this Mac said, not a defect: every protection the source
    // answers for is not read, with the reason, and never guessed at. No such exception reaches whoever asked.
    // Whatever else is thrown is a defect, and is left to whoever asked to say so.
    public static IReadOnlyList<Reading> WhereItsCallsAre(IReadOnlyList<SourcedProtection> answers, DateTimeOffset at, Func<IReadOnlyList<Reading>> read)
    {
        try
        {
            return read();
        }
        catch (Exception notThere) when (IsACallThatIsNotThere(notThere))
        {
            return CallNotThere.NotRead(answers, at);
        }
    }

    /// <summary>Whether what was thrown is the runtime saying that a call, or the library of one, is not on this macOS.</summary>
    public static bool IsACallThatIsNotThere(Exception thrown) => thrown is EntryPointNotFoundException or DllNotFoundException;

    /// <summary>A call the source reads by, or the library of one, is not on this macOS.</summary>
    public static SourceReadError CallNotThere { get; } = new(ReadFault.CallNotThere, "This version of macOS does not have a call, or the library of one, that it is read by.");

    /// <summary>What a call into macOS that failed comes to, by the number of its error.</summary>
    public static SourceReadError Unanswered(int error) => error switch
    {
        MacSystem.NotPermitted or MacSystem.AccessDenied => new SourceReadError(ReadFault.Refused, "macOS refused the account SwitchBoard runs as."),
        MacSystem.NoSuchEntry => new SourceReadError(ReadFault.NotThere, "This version of macOS has nothing of that name to ask."),
        _ => new SourceReadError(ReadFault.CallFailed, $"The call failed (error {error})."),
    };

    /// <summary>A key a file was expected to state, and does not.</summary>
    public static SourceReadError NotStated(string key) =>
        new(ReadFault.NotThere, $"The file does not state {key}. What macOS then does is its own default, which is not read here.");

    /// <summary>A key a file states with a value of another kind than it had when this was verified.</summary>
    public static SourceReadError NotOfItsKind(string key, string kind) =>
        new(ReadFault.NotAPlainValue, $"The file states {key}, and not as {kind}, which is what it was when this was verified.");
}
