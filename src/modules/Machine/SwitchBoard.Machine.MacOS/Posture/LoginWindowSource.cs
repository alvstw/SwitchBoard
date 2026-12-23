using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Machine.MacOS.PropertyLists;

namespace SwitchBoard.Machine.MacOS.Posture;

/// <summary>
/// Automatic login and the guest account, as the login window's preferences hold them: one property list. For
/// both, on is the exposed way.
/// </summary>
/// <remarks>
/// <para>
/// Verified on macOS 27.0.1 and re-verified on macOS 27.3.1, as a standard account in a login session: the file is there, is read through no
/// link, states the guest account as a boolean, and names no account to log in. That a name there switches
/// automatic login on is how macOS has kept it for many releases; no account was set to log in to see it.
/// </para>
/// <para>
/// A reading says what this one file states. Where a configuration profile manages the login window, macOS
/// keeps what the profile says in another place and goes by that, and that place is not read.
/// </para>
/// </remarks>
internal sealed class LoginWindowSource(
    IRunningMacOsVersionProvider versionProvider,
    PropertyListFile files,
    Protection protection,
    string file)
    : ProtectionSource(versionProvider, protection, file)
{
    internal const string PreferencesFile = "/Library/Preferences/com.apple.loginwindow.plist";

    private const string AutomaticLoginKey = "autoLoginUser";
    private const string GuestKey = "GuestEnabled";

    public override VerifiedVersions VerifiedOn { get; } = VerifiedVersions.Of("27", "27");

    protected override Result<PostureReading> Read(DateTimeOffset at)
    {
        var read = files.ReadDictionary(Source);
        if (read.IsFailure)
        {
            return read.Error;
        }

        return Protection == Protection.AutomaticLogin ? AutomaticLogin(read.Value, at) : Guest(read.Value, at);
    }

    // macOS switches automatic login off by taking the account's name out of the file, so no name there is the
    // file saying "off", and not the file saying nothing. Whose name it is, is never put in the reading.
    private Result<PostureReading> AutomaticLogin(PropertyListDictionary preferences, DateTimeOffset at) => preferences[AutomaticLoginKey] switch
    {
        null => PostureReading.Switched(Protection.AutomaticLogin, on: false, Source, at, "The file names no account to log in when this Mac starts."),
        PropertyListText { Value.Length: > 0 } => PostureReading.Switched(Protection.AutomaticLogin, on: true, Source, at, "The file names an account to log in when this Mac starts."),
        PropertyListText => new SourceReadError(ReadFault.NotAPlainValue, $"The file states {AutomaticLoginKey}, and as an empty name."),
        _ => SourceReadings.NotOfItsKind(AutomaticLoginKey, "text"),
    };

    private Result<PostureReading> Guest(PropertyListDictionary preferences, DateTimeOffset at) => preferences[GuestKey] switch
    {
        null => SourceReadings.NotStated(GuestKey),
        PropertyListBoolean { Value: var on } => PostureReading.Switched(Protection.GuestAccount, on, Source, at, $"{GuestKey} is {(on ? "true" : "false")} in the file."),
        _ => SourceReadings.NotOfItsKind(GuestKey, "a boolean"),
    };
}
