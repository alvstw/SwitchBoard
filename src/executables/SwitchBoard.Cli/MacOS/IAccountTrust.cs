using System.Security.Cryptography.X509Certificates;

namespace SwitchBoard.Cli.MacOS;

/// <summary>What the trust settings of the account that runs the command hold for a certificate.</summary>
internal enum AccountTrustState
{
    /// <summary>The account has no trust settings for it. A browser shows its warning.</summary>
    NotTrusted = 0,

    /// <summary>Trusted for TLS, for the one name, as this command sets it, and for nothing more.</summary>
    Trusted = 1,

    /// <summary>The account has trust settings for it that this command did not write: wider, or other.</summary>
    TrustedOtherwise = 2,

    /// <summary>The account's trust settings could not be read.</summary>
    Unreadable = 3,
}

/// <summary>
/// The trust settings of the account that runs the command, and of no other account. Nothing here can reach the
/// Mac's own trust store, which takes an administrator, or another account's.
/// </summary>
internal interface IAccountTrust
{
    /// <summary>What the account's trust settings hold for a certificate: what was written, read back.</summary>
    AccountTrustState StateOf(X509Certificate2 certificate, string name);

    /// <summary>
    /// Whether macOS itself, asked as this account, takes a certificate for the TLS server of a name. It is
    /// what a browser that goes by the system's judgement will do, and it is asked without the network.
    /// </summary>
    /// <param name="certificate">The certificate a server would present.</param>
    /// <param name="name">The name it would be asked under.</param>
    /// <param name="why">When it is not accepted, the system's own words for why.</param>
    bool Accepts(X509Certificate2 certificate, string name, out string? why);

    /// <summary>
    /// Trusts a certificate for TLS for one name. macOS asks the account for its own password. Answers with
    /// the system's status: zero when it is done.
    /// </summary>
    int Trust(X509Certificate2 certificate, string name);

    /// <summary>Removes this account's trust settings for a certificate. Zero when it is done.</summary>
    int Remove(X509Certificate2 certificate);

    /// <summary>The system's own words for a status, for a person to read.</summary>
    string Describe(int status);
}
