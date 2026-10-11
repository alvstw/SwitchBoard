using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace SwitchBoard.Transport;

/// <summary>
/// Everything a program of SwitchBoard's does before it listens, in one place and one order, so that the
/// daemon and the web gateway cannot differ in it: take the sockets launchd holds, take the directory for the
/// served key, read the identity, and refuse whatever is wider than it may be.
/// </summary>
public static class Serving
{
    /// <summary>No file of an identity is anywhere near this large. A larger one is not read.</summary>
    public const long LargestIdentityFileBytes = 64 * 1024;

    private const UnixFileMode KeyForOthers =
        UnixFileMode.GroupWrite | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;

    /// <summary>Prepares to serve. Nothing listens yet when it returns.</summary>
    /// <param name="settings">Where the identity is.</param>
    /// <param name="scope">What the certificate may be, for this program.</param>
    /// <param name="socketName">The name the program's job declares its sockets under.</param>
    /// <param name="port">The port this program serves on. Sockets handed over must be on it.</param>
    /// <param name="now">The instant, for the certificate's dates.</param>
    public static ServingStart Prepare(ServingSettings settings, CertificateScope scope, string socketName, int port, DateTimeOffset now) =>
        Prepare(settings, scope, LaunchdSockets.Take(socketName), port, now);

    /// <summary>The same, with launchd's answer given. It is what a test calls.</summary>
    public static ServingStart Prepare(ServingSettings settings, CertificateScope scope, LaunchdSocketSet sockets, int port, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(scope);
        ArgumentNullException.ThrowIfNull(sockets);

        var problems = new List<string>();
        var remarks = new List<string>();

        // SECURITY INVARIANT: a program that launchd started listens on what launchd handed it and on nothing
        // else, and what it was handed is on loopback and on its own port. A job definition that said
        // otherwise is refused here, by the program, whoever wrote it.
        var installed = sockets.Answer != LaunchdSocketsAnswer.NotStartedByLaunchd;
        if (sockets.Answer == LaunchdSocketsAnswer.Refused || (installed && sockets.Handles.Count == 0))
        {
            problems.Add($"launchd started this program and did not hand over its sockets (error {sockets.Error}). It does not bind a port for itself.");
        }

        problems.AddRange(SocketProblems(sockets.Handles, port));

        if (string.IsNullOrWhiteSpace(settings.KeyScratch))
        {
            if (installed)
            {
                problems.Add("No directory is named for the key it serves with. An installed program has one of its own.");
            }
        }
        else if (ServingKeyScratch.Violations(settings.KeyScratch) is { Count: > 0 } refused)
        {
            problems.AddRange(refused.Select(violation => $"The directory for the key it serves with: {violation}"));
        }

        var certificateText = ReadIdentityFile(settings.CertificatePath, "certificate", key: false, problems);
        var keyText = ReadIdentityFile(settings.KeyPath, "key", key: true, problems);
        if (problems.Count > 0 || certificateText is null || keyText is null)
        {
            return new ServingStart(problems, remarks, null, []);
        }

        var identity = new TransportIdentity(certificateText, keyText);
        try
        {
            // The certificate alone. It is not joined with its key to be looked at: joined, the Mac keeps the
            // key in a store, and nothing has yet said where that store may be.
            using var read = identity.Certificate();

            // SECURITY INVARIANT: a program serves only with a certificate that is within its scope. A file
            // someone replaced with a wider one, an authority or another name, stops the program.
            problems.AddRange(scope.Wider(read).Select(violation => $"The certificate at '{settings.CertificatePath}': {violation}"));
            if (CertificateScope.NotHolding(read, now) is { } lapse)
            {
                remarks.Add($"The certificate at '{settings.CertificatePath}': {lapse} It is served with all the same; what reads its dates will refuse it.");
            }
        }
        catch (Exception unreadable) when (unreadable is CryptographicException or ArgumentException)
        {
            problems.Add($"'{settings.CertificatePath}' and '{settings.KeyPath}' are not a certificate and its own key.");
        }

        if (problems.Count == 0 && !identity.KeyIsTheCertificatesOwn())
        {
            problems.Add($"'{settings.CertificatePath}' and '{settings.KeyPath}' are not a certificate and its own key.");
        }

        if (problems.Count > 0)
        {
            return new ServingStart(problems, remarks, null, []);
        }

        try
        {
            if (!string.IsNullOrWhiteSpace(settings.KeyScratch) && ServingKeyScratch.Take(settings.KeyScratch) is > 0 and var left)
            {
                remarks.Add($"Removed {left} thing(s) that an earlier run left in '{settings.KeyScratch}'.");
            }

            return new ServingStart(problems, remarks, identity.ForServing(), sockets.Handles);
        }
        catch (Exception refusedBySystem) when (refusedBySystem is CryptographicException or IOException or UnauthorizedAccessException)
        {
            // What the Mac's own cryptography said is the one thing that tells an account that cannot keep a
            // key from a file that is wrong, so it is passed on as it came.
            problems.Add($"The system would not take the key to serve with: {refusedBySystem.Message}");
            return new ServingStart(problems, remarks, null, []);
        }
    }

    /// <summary>Says what is wrong with sockets that were handed over, for a program that serves on a port.</summary>
    public static IReadOnlyList<string> SocketProblems(IReadOnlyList<int> handles, int port)
    {
        ArgumentNullException.ThrowIfNull(handles);
        var problems = new List<string>();
        foreach (var handle in handles)
        {
            if (HandedSocket.Read(handle, out var error) is not { } socket)
            {
                problems.Add($"launchd handed over something that cannot be read as a socket (error {error}).");
            }
            else if (!socket.IsTcp || socket.Address is null)
            {
                problems.Add("launchd handed over something that is not a TCP socket.");
            }
            else if (!IPAddress.IsLoopback(socket.Address))
            {
                problems.Add($"launchd handed over a socket on {socket.Address}, which is not this Mac's loopback. It is not listened on.");
            }
            else if (socket.Port != port)
            {
                problems.Add($"launchd handed over a socket on port {socket.Port}, and this program's port is {port}.");
            }
        }

        return problems;
    }

    private static string? ReadIdentityFile(string? path, string what, bool key, List<string> problems)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            problems.Add($"No {what} is named. A program of SwitchBoard's serves over TLS, and no setting turns that off.");
            return null;
        }

        if (!Path.IsPathFullyQualified(path))
        {
            problems.Add($"The {what} is named by '{path}', which is not a full path.");
            return null;
        }

        var file = new FileInfo(path);
        if (!file.Exists)
        {
            problems.Add($"The {what} was not found at '{path}'.");
            return null;
        }

        if (file.LinkTarget is not null)
        {
            problems.Add($"The {what} at '{path}' is a link. An identity is a file of its own, and a link is not followed.");
            return null;
        }

        try
        {
            // Opened once: its size and who may read it are asked of what was opened, and that is what is read.
            using var opened = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            var length = RandomAccess.GetLength(opened);
            if (length > LargestIdentityFileBytes)
            {
                problems.Add($"The file at '{path}' is too large to be a {what}.");
                return null;
            }

            // SECURITY INVARIANT: a key that an account outside the program's own group can read, or that the
            // group can write, is not served with. It would say who the program is for whoever read it.
            if (key && (File.GetUnixFileMode(opened) & KeyForOthers) != 0)
            {
                problems.Add($"The key at '{path}' can be read by others, or written by its group. It is not served with.");
                return null;
            }

            var bytes = new byte[length];
            var read = 0;
            while (read < bytes.Length && RandomAccess.Read(opened, bytes.AsSpan(read), read) is > 0 and var more)
            {
                read += more;
            }

            return Encoding.UTF8.GetString(bytes, 0, read);
        }
        catch (Exception unreadable) when (unreadable is IOException or UnauthorizedAccessException)
        {
            problems.Add($"The {what} at '{path}' could not be read: {unreadable.Message}");
            return null;
        }
    }
}
