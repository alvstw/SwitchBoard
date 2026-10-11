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
/// Verified on macOS 27.0.1, as a standard account in a login session: the file is there, is read through no
/// link, states the guest account as a boolean, and names no account to log in. That a name there switches
/// automatic login on is how macOS has kept it for many releases; no account was set to log in to see it.
/// </para>
/// <para>
/// A reading says what this one file states. Where a configuration profile manages the login window, macOS
/// keeps what the profile says in another place and goes by that, and that place is not read.
/// </para>
/// </remarks>
internal sealed class LoginWindowSource : IProtectionSource
{
    internal const string PreferencesFile = "/Library/Preferences/com.apple.loginwindow.plist";

    private const string AutomaticLoginKey = "autoLoginUser";
    private const string GuestKey = "GuestEnabled";

    private readonly PropertyListFile _files;
    private readonly SourcedProtection _automaticLogin;
    private readonly SourcedProtection _guest;

    public LoginWindowSource(PropertyListFile files, string file)
    {
        _files = files;
        _automaticLogin = new SourcedProtection(Protection.AutomaticLogin, file);
        _guest = new SourcedProtection(Protection.GuestAccount, file);
        Answers = [_automaticLogin, _guest];
    }

    public string Name => "the login window's preferences";

    public IReadOnlyList<SourcedProtection> Answers { get; }

    public VerifiedVersions VerifiedOn { get; } = VerifiedVersions.Of("27.0.1", "27.0.1");

    public IReadOnlyList<Reading> Read(DateTimeOffset at) => SourceReadings.WhereItsCallsAre(Answers, at, () => Stated(at));

    private IReadOnlyList<Reading> Stated(DateTimeOffset at)
    {
        var read = _files.ReadDictionary(_automaticLogin.Source);
        if (read.IsFailure)
        {
            return read.Error.NotRead(Answers, at);
        }

        return [AutomaticLogin(read.Value, at), Guest(read.Value, at)];
    }

    // macOS switches automatic login off by taking the account's name out of the file, so no name there is the
    // file saying "off", and not the file saying nothing. Whose name it is, is never put in the reading.
    private Reading AutomaticLogin(PropertyListDictionary preferences, DateTimeOffset at) => preferences[AutomaticLoginKey] switch
    {
        null => Reading.Switched(Protection.AutomaticLogin, on: false, _automaticLogin.Source, at, "The file names no account to log in when this Mac starts."),
        PropertyListText { Value.Length: > 0 } => Reading.Switched(Protection.AutomaticLogin, on: true, _automaticLogin.Source, at, "The file names an account to log in when this Mac starts."),
        PropertyListText => new SourceReadError(ReadFault.NotAPlainValue, $"The file states {AutomaticLoginKey}, and as an empty name.").NotRead(_automaticLogin, at),
        _ => SourceReadings.NotOfItsKind(AutomaticLoginKey, "text").NotRead(_automaticLogin, at),
    };

    private Reading Guest(PropertyListDictionary preferences, DateTimeOffset at) => preferences[GuestKey] switch
    {
        null => SourceReadings.NotStated(GuestKey).NotRead(_guest, at),
        PropertyListBoolean { Value: var on } => Reading.Switched(Protection.GuestAccount, on, _guest.Source, at, $"{GuestKey} is {(on ? "true" : "false")} in the file."),
        _ => SourceReadings.NotOfItsKind(GuestKey, "a boolean").NotRead(_guest, at),
    };
}
