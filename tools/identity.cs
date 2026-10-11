#:project ../src/foundation/SwitchBoard.Transport/SwitchBoard.Transport.csproj
#:property RestorePackagesWithLockFile=false

// Makes throwaway identities for running SwitchBoard from source: what the installer makes on an installed Mac.
//
//   dotnet run --file tools/identity.cs -- [<directory>]
//
// The daemon and the web gateway serve over TLS and have no setting that turns that off, so a daemon run from
// source needs an identity like any other. This writes one for the daemon and one for the dashboard into a
// directory, local/identity by default, which Git ignores, and prints what each program is told and how a
// script binds to the daemon. Run again, it makes new ones: whatever bound to the old ones binds no longer.
// A key written here never leaves this Mac and is no part of a release.

using SwitchBoard.Transport;

var repository = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", ".."));
for (var up = new DirectoryInfo(Environment.CurrentDirectory); up is not null; up = up.Parent)
{
    if (File.Exists(Path.Combine(up.FullName, "SwitchBoard.slnx")))
    {
        repository = up.FullName;
        break;
    }
}

// It takes one thing, a directory. What looks like an option is not taken for the name of one: keys made into
// a directory called "--help", in whatever directory this was run from, are keys nobody knows are there.
if (args.Length > 1 || (args.Length == 1 && args[0].StartsWith('-')))
{
    Console.Error.WriteLine("Usage: dotnet run --file tools/identity.cs [-- <directory>]. Without one, local/identity.");
    return 2;
}

var directory = Path.GetFullPath(args.Length > 0 ? args[0] : Path.Combine(repository, "local", "identity"));
Directory.CreateDirectory(directory);
File.SetUnixFileMode(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

var now = DateTimeOffset.UtcNow;
string Keep(string name, string text, bool key)
{
    var path = Path.Combine(directory, name);

    // A key is made for its owner alone before anything is written into it.
    File.Delete(path);
    using (var made = new FileStream(path, new FileStreamOptions
    {
        Mode = FileMode.CreateNew,
        Access = FileAccess.Write,
        UnixCreateMode = key ? UnixFileMode.UserRead | UnixFileMode.UserWrite : UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead,
    }))
    using (var writer = new StreamWriter(made))
    {
        writer.Write(text);
    }

    return path;
}

var daemon = TransportIdentity.Make(CertificateScope.Daemon, now);
var dashboard = TransportIdentity.Make(CertificateScope.Dashboard, now);
var daemonCertificate = Keep("daemon.crt", daemon.CertificatePem, key: false);
var daemonKey = Keep("daemon.key", daemon.KeyPem, key: true);
var dashboardCertificate = Keep("dashboard.crt", dashboard.CertificatePem, key: false);
var dashboardKey = Keep("dashboard.key", dashboard.KeyPem, key: true);
var pin = ServerPin.Of(daemon.Certificate());

Console.WriteLine($"""
    Identities made in {directory}

    The daemon:
      export Transport__Certificate="{daemonCertificate}"
      export Transport__Key="{daemonKey}"
      dotnet run --project src/executables/SwitchBoard.Daemon

    A script binds to the daemon by its certificate, or by its key:
      curl --cacert "{daemonCertificate}" https://127.0.0.1:7780/health
      curl --cacert "{daemonCertificate}" --pinnedpubkey '{pin}' https://127.0.0.1:7780/health

    The web gateway, in another terminal:
      export Transport__Certificate="{dashboardCertificate}"
      export Transport__Key="{dashboardKey}"
      export Web__DaemonCertificate="{daemonCertificate}"
      export Web__DashboardDirectory="{Path.Combine(repository, "dashboard", "dist")}"
      dotnet run --project src/executables/SwitchBoard.WebGateway

    The dashboard is then at https://{CertificateScope.DashboardName}:7781. A browser warns until this account trusts
    the certificate, for TLS and that one name only:
      dotnet run --project src/executables/SwitchBoard.Cli -- platform dashboard trust --certificate "{dashboardCertificate}"

    The dashboard's development server:
      export SWITCHBOARD_DAEMON_CERTIFICATE="{daemonCertificate}"
      (cd dashboard && npm run dev)
    """);

return 0;
