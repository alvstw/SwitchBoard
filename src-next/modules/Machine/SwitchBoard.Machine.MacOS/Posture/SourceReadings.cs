using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;

namespace SwitchBoard.Machine.MacOS.Posture;

internal static class SourceReadings
{
    // SECURITY INVARIANT: whatever stops a source from being read becomes a reading that is not read, with the
    // reason. No source turns a refusal, a missing file, or a value it does not understand into on or off.
    public static PostureReading NotRead(this Error error, Protection protection, string source, DateTimeOffset at) =>
        error is SourceReadError fault
            ? PostureReading.NotRead(protection, fault.Why, source, at, fault.Message)
            : PostureReading.NotRead(protection, NotReadReason.Failed, source, at, "Reading this protection failed.");

    public static SourceReadError WithContext(Error error, string message) =>
        new(error is SourceReadError fault ? fault.Fault : ReadFault.CallFailed, message);

    public static bool IsReadFailure(Exception error) =>
        error is EntryPointNotFoundException or DllNotFoundException or BadImageFormatException
            or IOException or UnauthorizedAccessException or System.Security.SecurityException;

    // SECURITY INVARIANT: a source is asked on every version of macOS, the ones nobody verified it on as well.
    // There a call it reads by may not be there, or the library the call is in, and the runtime says so by
    // throwing as the call is made. That is something this Mac said, not a defect: every protection the source
    // answers for is not read, with the reason, and never guessed at. No such exception reaches whoever asked.
    public static SourceReadError Failure(Exception error) => error switch
    {
        EntryPointNotFoundException or DllNotFoundException or BadImageFormatException =>
            new(ReadFault.CallNotThere, "A system call or library is unavailable on this version of macOS."),
        UnauthorizedAccessException or System.Security.SecurityException => Unanswered(MacSystem.AccessDenied),
        FileNotFoundException or DirectoryNotFoundException => Unanswered(MacSystem.NoSuchEntry),
        _ => new(ReadFault.CallFailed, "The system could not complete the read."),
    };

    /// <summary>What a call into macOS that failed comes to, by the number of its error.</summary>
    public static SourceReadError Unanswered(int error) => error switch
    {
        MacSystem.NotPermitted or MacSystem.AccessDenied => new SourceReadError(ReadFault.Refused, "macOS refused the account that read it."),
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
