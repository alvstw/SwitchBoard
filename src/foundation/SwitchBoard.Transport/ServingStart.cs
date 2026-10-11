using System.Security.Cryptography.X509Certificates;

namespace SwitchBoard.Transport;

/// <summary>
/// What a program serves with, once all of it has been checked, or why it will not serve.
/// </summary>
/// <param name="Problems">Everything that keeps the program from serving, each in words. Empty: it may.</param>
/// <param name="Remarks">What the program says at start and serves in spite of.</param>
/// <param name="Certificate">The certificate with its key. Null when there are problems.</param>
/// <param name="Handles">
/// The listening sockets launchd handed over. Empty: launchd did not start this program, and it binds its own.
/// </param>
public sealed record ServingStart(
    IReadOnlyList<string> Problems,
    IReadOnlyList<string> Remarks,
    X509Certificate2? Certificate,
    IReadOnlyList<int> Handles) : IDisposable
{
    /// <summary>Whether the program may serve.</summary>
    public bool MayServe => Problems.Count == 0 && Certificate is not null;

    /// <summary>Lets go of the key, which removes it from where the Mac kept it. Called when serving has stopped.</summary>
    public void Dispose() => Certificate?.Dispose();
}
