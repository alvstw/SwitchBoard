using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace SwitchBoard.Transport.Tests;

/// <summary>
/// What a program does before it listens: it serves with an identity that is within its scope and kept as a
/// key should be, on what launchd handed it when launchd started it, and with anything else it says what is
/// wrong and serves nothing.
/// </summary>
[Collection(ChangesTheTemporaryDirectory.Name)]
public sealed class ServingTests : IDisposable
{
    private const int Port = 47780;
    private const UnixFileMode OwnAccountOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
    private const UnixFileMode AsInstalled = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead;

    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;
    private static readonly LaunchdSocketSet FromSource = new(LaunchdSocketsAnswer.NotStartedByLaunchd, [], 0);

    private readonly string? _temporaryBefore = Environment.GetEnvironmentVariable("TMPDIR");
    private readonly string _root = Directory.CreateTempSubdirectory("switchboard-serving-").FullName;
    private readonly List<Socket> _sockets = [];

    public void Dispose()
    {
        Environment.SetEnvironmentVariable("TMPDIR", _temporaryBefore);
        _sockets.ForEach(socket => socket.Dispose());
        Directory.Delete(_root, recursive: true);
    }

    private static void SetMode(string path, UnixFileMode mode)
    {
        File.SetUnixFileMode(path, mode);
    }

    private ServingSettings Written(TransportIdentity identity, UnixFileMode keyMode = UnixFileMode.UserRead | UnixFileMode.UserWrite, string? scratch = null)
    {
        var name = Guid.NewGuid().ToString("N");
        var certificate = Path.Combine(_root, name + ".crt");
        var key = Path.Combine(_root, name + ".key");
        File.WriteAllText(certificate, identity.CertificatePem);
        File.WriteAllText(key, identity.KeyPem);
        SetMode(key, keyMode);
        return new ServingSettings(certificate, key, scratch);
    }

    private ServingSettings ADaemons(string? scratch = null) => Written(TransportIdentity.Make(CertificateScope.Daemon, Now), scratch: scratch);

    private string AScratch()
    {
        var directory = Directory.CreateDirectory(Path.Combine(_root, Guid.NewGuid().ToString("N"), ServingKeyScratch.DirectoryName)).FullName;
        SetMode(directory, OwnAccountOnly);
        return directory;
    }

    private int Listening(IPAddress address, SocketType type = SocketType.Stream)
    {
        var socket = new Socket(address.AddressFamily, type, type == SocketType.Stream ? ProtocolType.Tcp : ProtocolType.Udp);
        if (address.IsIPv4MappedToIPv6)
        {
            socket.DualMode = true;
        }

        socket.Bind(new IPEndPoint(address, 0));
        if (type == SocketType.Stream)
        {
            socket.Listen();
        }

        _sockets.Add(socket);
        return (int)socket.SafeHandle.DangerousGetHandle();
    }

    private int PortOf(int handle) => ((IPEndPoint)_sockets.Single(socket => (int)socket.SafeHandle.DangerousGetHandle() == handle).LocalEndPoint!).Port;

    private static LaunchdSocketSet Handed(params int[] handles) => new(LaunchdSocketsAnswer.Handed, handles, 0);

    [Fact]
    public void A_program_run_from_source_serves_with_its_identity_and_binds_its_own_port()
    {
        using var start = Serving.Prepare(ADaemons(), CertificateScope.Daemon, FromSource, Port, Now);

        Assert.True(start.MayServe, string.Join(' ', start.Problems));
        Assert.Empty(start.Problems);
        Assert.Empty(start.Remarks);
        Assert.Empty(start.Handles);
        Assert.True(start.Certificate!.HasPrivateKey);
        Assert.Empty(CertificateScope.Daemon.Violations(start.Certificate, Now));
    }

    [Fact]
    public void With_no_identity_named_it_serves_nothing_and_says_that_no_setting_turns_tls_off()
    {
        using var start = Serving.Prepare(new ServingSettings(null, " ", null), CertificateScope.Daemon, FromSource, Port, Now);

        Assert.False(start.MayServe);
        Assert.Null(start.Certificate);
        Assert.Equal(2, start.Problems.Count);
        Assert.Contains(start.Problems, problem => problem.StartsWith("No certificate is named.", StringComparison.Ordinal) && problem.Contains("no setting turns that off", StringComparison.Ordinal));
        Assert.Contains(start.Problems, problem => problem.StartsWith("No key is named.", StringComparison.Ordinal));
    }

    [Fact]
    public void A_file_that_is_not_there_or_not_named_in_full_is_said()
    {
        var good = ADaemons();

        using var missing = Serving.Prepare(good with { KeyPath = Path.Combine(_root, "none.key") }, CertificateScope.Daemon, FromSource, Port, Now);
        using var relative = Serving.Prepare(good with { CertificatePath = "daemon.crt" }, CertificateScope.Daemon, FromSource, Port, Now);

        Assert.Contains("The key was not found at", Assert.Single(missing.Problems), StringComparison.Ordinal);
        Assert.Contains("not a full path", Assert.Single(relative.Problems), StringComparison.Ordinal);
        Assert.False(missing.MayServe || relative.MayServe);
    }

    [Theory]
    [InlineData(UnixFileMode.OtherRead)]
    [InlineData(UnixFileMode.OtherWrite)]
    [InlineData(UnixFileMode.OtherExecute)]
    [InlineData(UnixFileMode.GroupWrite)]
    public void A_key_that_others_can_read_or_its_group_can_write_is_not_served_with(UnixFileMode more)
    {
        var settings = Written(TransportIdentity.Make(CertificateScope.Daemon, Now), AsInstalled | more);

        using var start = Serving.Prepare(settings, CertificateScope.Daemon, FromSource, Port, Now);

        Assert.False(start.MayServe);
        Assert.Contains("can be read by others, or written by its group", Assert.Single(start.Problems), StringComparison.Ordinal);
    }

    [Fact]
    public void A_key_kept_as_the_installer_keeps_it_is_served_with()
    {
        using var start = Serving.Prepare(Written(TransportIdentity.Make(CertificateScope.Daemon, Now), AsInstalled), CertificateScope.Daemon, FromSource, Port, Now);

        Assert.True(start.MayServe, string.Join(' ', start.Problems));
    }

    // What is asked about a file is asked of what was opened, so a link cannot stand in front of a file that
    // would have been refused, and an identity is a file of its own in any case.
    [Fact]
    public void An_identity_behind_a_link_is_not_followed_whatever_it_leads_to()
    {
        var real = ADaemons();
        var large = Path.Combine(_root, "large.crt");
        File.WriteAllText(large, new string('x', (int)Serving.LargestIdentityFileBytes + 1));
        var linkToLarge = Path.Combine(_root, "link-to-large.crt");
        var linkToKey = Path.Combine(_root, "link-to.key");
        File.CreateSymbolicLink(linkToLarge, large);
        File.CreateSymbolicLink(linkToKey, real.KeyPath!);

        using var certificate = Serving.Prepare(real with { CertificatePath = linkToLarge }, CertificateScope.Daemon, FromSource, Port, Now);
        using var key = Serving.Prepare(real with { KeyPath = linkToKey }, CertificateScope.Daemon, FromSource, Port, Now);

        Assert.False(certificate.MayServe || key.MayServe);
        Assert.Contains("is a link", Assert.Single(certificate.Problems), StringComparison.Ordinal);
        Assert.Contains("is a link", Assert.Single(key.Problems), StringComparison.Ordinal);
    }

    [Fact]
    public void An_identity_never_says_its_key()
    {
        var identity = TransportIdentity.Make(CertificateScope.Daemon, Now);

        Assert.DoesNotContain(identity.KeyPem.Split('\n')[1], identity.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("PRIVATE KEY", $"{identity}", StringComparison.Ordinal);
    }

    [Fact]
    public void A_file_too_large_to_be_an_identity_is_not_read()
    {
        var settings = ADaemons();
        File.WriteAllText(settings.CertificatePath!, new string('x', (int)Serving.LargestIdentityFileBytes + 1));

        using var start = Serving.Prepare(settings, CertificateScope.Daemon, FromSource, Port, Now);

        Assert.Contains("too large to be a certificate", Assert.Single(start.Problems), StringComparison.Ordinal);
    }

    [Fact]
    public void A_key_that_is_not_the_certificates_own_is_said_and_so_is_a_file_that_is_neither()
    {
        var one = ADaemons();
        var other = ADaemons();
        var nonsense = ADaemons();
        File.WriteAllText(nonsense.CertificatePath!, "not a certificate at all");

        using var mixed = Serving.Prepare(one with { KeyPath = other.KeyPath }, CertificateScope.Daemon, FromSource, Port, Now);
        using var unread = Serving.Prepare(nonsense, CertificateScope.Daemon, FromSource, Port, Now);

        Assert.Contains("are not a certificate and its own key", Assert.Single(mixed.Problems), StringComparison.Ordinal);
        Assert.Contains("are not a certificate and its own key", Assert.Single(unread.Problems), StringComparison.Ordinal);
        Assert.False(mixed.MayServe || unread.MayServe);
    }

    [Fact]
    public void A_certificate_wider_than_the_programs_scope_stops_it_and_each_way_it_is_wider_is_said()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=wide", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(certificateAuthority: true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyCertSign, true));
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("*.localhost");
        request.CertificateExtensions.Add(names.Build());
        using var wide = request.CreateSelfSigned(Now.AddMinutes(-1), Now.AddDays(30));
        var settings = Written(new TransportIdentity(wide.ExportCertificatePem(), key.ExportPkcs8PrivateKeyPem()));

        using var start = Serving.Prepare(settings, CertificateScope.Dashboard, FromSource, Port, Now);

        Assert.False(start.MayServe);
        Assert.Null(start.Certificate);
        Assert.Contains(start.Problems, problem => problem.Contains("It is an authority", StringComparison.Ordinal));
        Assert.Contains(start.Problems, problem => problem.Contains("may do more than sign a handshake", StringComparison.Ordinal));
        Assert.Contains(start.Problems, problem => problem.Contains("It answers to *.localhost", StringComparison.Ordinal));
        Assert.All(start.Problems, problem => Assert.StartsWith($"The certificate at '{settings.CertificatePath}':", problem, StringComparison.Ordinal));
    }

    [Fact]
    public void The_daemons_identity_is_not_served_as_the_dashboards_nor_the_other_way_round()
    {
        using var asDashboard = Serving.Prepare(ADaemons(), CertificateScope.Dashboard, FromSource, Port, Now);
        using var asDaemon = Serving.Prepare(Written(TransportIdentity.Make(CertificateScope.Dashboard, Now)), CertificateScope.Daemon, FromSource, Port, Now);

        Assert.False(asDashboard.MayServe || asDaemon.MayServe);
        Assert.Contains(asDashboard.Problems, problem => problem.Contains("may answer to switchboard.localhost and nothing else", StringComparison.Ordinal));
        Assert.Contains(asDaemon.Problems, problem => problem.Contains("It answers to switchboard.localhost", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(6 * 365)]
    [InlineData(-1)]
    public void A_certificate_that_does_not_hold_today_is_served_with_and_remarked_on(int daysFromNow)
    {
        var settings = ADaemons();

        using var start = Serving.Prepare(settings, CertificateScope.Daemon, FromSource, Port, Now.AddDays(daysFromNow));

        Assert.True(start.MayServe, string.Join(' ', start.Problems));
        var remark = Assert.Single(start.Remarks);
        Assert.Contains("It does not hold now", remark, StringComparison.Ordinal);
        Assert.Contains("served with all the same", remark, StringComparison.Ordinal);
    }

    [Fact]
    public void A_program_launchd_started_and_gave_nothing_does_not_serve_and_does_not_bind_for_itself()
    {
        using var start = Serving.Prepare(ADaemons(AScratch()), CertificateScope.Daemon, new LaunchdSocketSet(LaunchdSocketsAnswer.Refused, [], 2), Port, Now);

        Assert.False(start.MayServe);
        Assert.Empty(start.Handles);
        var problem = Assert.Single(start.Problems);
        Assert.Contains("did not hand over its sockets (error 2)", problem, StringComparison.Ordinal);
        Assert.Contains("does not bind a port for itself", problem, StringComparison.Ordinal);
    }

    [Fact]
    public void A_program_launchd_started_and_handed_no_socket_at_all_does_not_serve()
    {
        using var start = Serving.Prepare(ADaemons(AScratch()), CertificateScope.Daemon, Handed(), Port, Now);

        Assert.False(start.MayServe);
        Assert.Contains("did not hand over its sockets", Assert.Single(start.Problems), StringComparison.Ordinal);
    }

    [Fact]
    public void A_program_launchd_started_listens_on_what_it_was_handed_and_the_sockets_are_left_as_they_were()
    {
        var four = Listening(IPAddress.Loopback);
        var port = PortOf(four);

        using var start = Serving.Prepare(ADaemons(AScratch()), CertificateScope.Daemon, Handed(four), port, Now);

        Assert.True(start.MayServe, string.Join(' ', start.Problems));
        Assert.Equal([four], start.Handles);

        // Asking about the socket closed nothing and changed nothing: it still takes a connection.
        using var client = new TcpClient();
        client.Connect(IPAddress.Loopback, port);
        using var accepted = _sockets.Single().Accept();
        Assert.True(accepted.Connected);
    }

    [Fact]
    public void What_a_handed_socket_is_can_be_read_for_both_kinds_of_address_and_changes_nothing()
    {
        var four = Listening(IPAddress.Loopback);
        var six = Listening(IPAddress.IPv6Loopback);
        var mapped = Listening(IPAddress.Parse("::ffff:127.0.0.1"));
        var everywhere = Listening(IPAddress.IPv6Any);
        var datagrams = Listening(IPAddress.Loopback, SocketType.Dgram);
        _sockets[0].Blocking = false;

        Assert.Equal(new HandedSocket(true, IPAddress.Loopback, PortOf(four)), HandedSocket.Read(four, out _));
        Assert.Equal(new HandedSocket(true, IPAddress.IPv6Loopback, PortOf(six)), HandedSocket.Read(six, out _));
        Assert.True(IPAddress.IsLoopback(HandedSocket.Read(mapped, out _)!.Value.Address!));
        Assert.Equal(IPAddress.IPv6Any, HandedSocket.Read(everywhere, out _)!.Value.Address);
        Assert.False(HandedSocket.Read(datagrams, out _)!.Value.IsTcp);
        Assert.False(_sockets[0].Blocking);

        Assert.Null(HandedSocket.Read(-1, out var error));
        Assert.NotEqual(0, error);
    }

    [Fact]
    public void A_socket_handed_over_on_another_port_or_off_loopback_or_of_another_kind_is_refused()
    {
        var onLoopback = Listening(IPAddress.Loopback);
        var everywhere = Listening(IPAddress.Any);
        var datagrams = Listening(IPAddress.Loopback, SocketType.Dgram);
        using var file = File.OpenHandle(Path.Combine(_root, "a-file"), FileMode.Create, FileAccess.Write);
        var settings = ADaemons(AScratch());

        using var wrongPort = Serving.Prepare(settings, CertificateScope.Daemon, Handed(onLoopback), PortOf(onLoopback) + 1, Now);
        using var offLoopback = Serving.Prepare(settings, CertificateScope.Daemon, Handed(everywhere), PortOf(everywhere), Now);
        using var notTcp = Serving.Prepare(settings, CertificateScope.Daemon, Handed(datagrams), PortOf(datagrams), Now);
        using var notASocket = Serving.Prepare(settings, CertificateScope.Daemon, Handed((int)file.DangerousGetHandle()), Port, Now);

        Assert.Contains($"and this program's port is {PortOf(onLoopback) + 1}", Assert.Single(wrongPort.Problems), StringComparison.Ordinal);
        Assert.Contains("which is not this Mac's loopback", Assert.Single(offLoopback.Problems), StringComparison.Ordinal);
        Assert.Contains("not a TCP socket", Assert.Single(notTcp.Problems), StringComparison.Ordinal);
        Assert.Contains("launchd handed over something that", Assert.Single(notASocket.Problems), StringComparison.Ordinal);
        Assert.All((ServingStart[])[wrongPort, offLoopback, notTcp, notASocket], start =>
        {
            Assert.False(start.MayServe);
            Assert.Empty(start.Handles);
        });
    }

    [Fact]
    public void One_bad_socket_among_good_ones_stops_the_program()
    {
        var good = Listening(IPAddress.Loopback);
        var six = Listening(IPAddress.IPv6Loopback);

        using var start = Serving.Prepare(ADaemons(AScratch()), CertificateScope.Daemon, Handed(good, six), PortOf(good), Now);

        Assert.False(start.MayServe);
        Assert.Contains($"on port {PortOf(six)}", Assert.Single(start.Problems), StringComparison.Ordinal);
    }

    [Fact]
    public void An_installed_program_on_a_Mac_must_have_a_directory_for_the_key_it_serves_with()
    {
        var handle = Listening(IPAddress.Loopback);

        using var start = Serving.Prepare(ADaemons(), CertificateScope.Daemon, Handed(handle), PortOf(handle), Now);

        Assert.False(start.MayServe);
        Assert.Contains("No directory is named for the key it serves with", Assert.Single(start.Problems), StringComparison.Ordinal);
    }

    [Fact]
    public void What_an_earlier_run_left_in_the_scratch_is_removed_and_remarked_on_and_the_runtime_uses_the_scratch()
    {
        var scratch = AScratch();
        File.WriteAllText(Path.Combine(scratch, "0123456789abcdef0123456789abcdef.keychain"), "left");
        File.WriteAllText(Path.Combine(scratch, ".fl0123ABCD"), string.Empty);

        using (var start = Serving.Prepare(ADaemons(scratch), CertificateScope.Daemon, FromSource, Port, Now))
        {
            Assert.True(start.MayServe, string.Join(' ', start.Problems));
            Assert.Contains("Removed 2 thing(s)", Assert.Single(start.Remarks), StringComparison.Ordinal);
            Assert.Equal(Path.TrimEndingDirectorySeparator(scratch), Path.TrimEndingDirectorySeparator(Path.GetTempPath()));
            Assert.DoesNotContain(Directory.EnumerateFiles(scratch), file => Path.GetFileName(file).StartsWith("0123456789abcdef", StringComparison.Ordinal));
            Assert.Equal(2, Directory.EnumerateFiles(scratch).Count());
        }

        // Letting go of the start lets go of the key, and the Mac's store for it is gone with it.
        Assert.Empty(Directory.EnumerateFileSystemEntries(scratch));
    }

    [Fact]
    public void A_key_is_kept_by_the_Mac_nowhere_but_in_the_scratch_not_even_for_an_instant()
    {
        // A directory's own time of change moves when anything is made in it, however briefly. So it tells
        // whether the Mac made a store for a key there and took it away again.
        var elsewhere = Directory.CreateDirectory(Path.Combine(_root, "elsewhere")).FullName;
        Environment.SetEnvironmentVariable("TMPDIR", elsewhere);
        var before = Directory.GetLastWriteTimeUtc(elsewhere);

        var made = TransportIdentity.Make(CertificateScope.Daemon, Now);
        var anothers = TransportIdentity.Make(CertificateScope.Daemon, Now);
        Assert.True(made.KeyIsTheCertificatesOwn());
        Assert.False(new TransportIdentity(made.CertificatePem, anothers.KeyPem).KeyIsTheCertificatesOwn());
        using var wider = Serving.Prepare(Written(made, scratch: AScratch()), CertificateScope.Dashboard, FromSource, Port, Now);
        using var mismatched = Serving.Prepare(Written(new TransportIdentity(made.CertificatePem, anothers.KeyPem), scratch: AScratch()), CertificateScope.Daemon, FromSource, Port, Now);
        var scratch = AScratch();
        using var start = Serving.Prepare(Written(made, scratch: scratch), CertificateScope.Daemon, FromSource, Port, Now);

        Assert.False(wider.MayServe || mismatched.MayServe);
        Assert.True(start.MayServe, string.Join(' ', start.Problems));
        Assert.Equal(2, Directory.EnumerateFiles(scratch).Count());
        Assert.Equal(before, Directory.GetLastWriteTimeUtc(elsewhere));
        Assert.Empty(Directory.EnumerateFileSystemEntries(elsewhere));
    }

    [Fact]
    public void Joining_a_certificate_with_its_key_is_what_makes_the_Mac_keep_it_which_the_test_above_rests_on()
    {
        var elsewhere = Directory.CreateDirectory(Path.Combine(_root, "joined")).FullName;
        Environment.SetEnvironmentVariable("TMPDIR", elsewhere);
        var before = Directory.GetLastWriteTimeUtc(elsewhere);
        var made = TransportIdentity.Make(CertificateScope.Daemon, Now);

        using (X509Certificate2.CreateFromPem(made.CertificatePem, made.KeyPem))
        {
        }

        Assert.NotEqual(before, Directory.GetLastWriteTimeUtc(elsewhere));
    }

    [Fact]
    public void A_scratch_that_others_can_enter_stops_the_program_and_is_not_touched()
    {
        var scratch = AScratch();
        SetMode(scratch, OwnAccountOnly | UnixFileMode.GroupExecute);
        File.WriteAllText(Path.Combine(scratch, "0123456789abcdef0123456789abcdef.keychain"), "left");
        var before = Path.GetTempPath();

        using var start = Serving.Prepare(ADaemons(scratch), CertificateScope.Daemon, FromSource, Port, Now);

        Assert.False(start.MayServe);
        Assert.StartsWith("The directory for the key it serves with:", Assert.Single(start.Problems), StringComparison.Ordinal);
        Assert.Single(Directory.EnumerateFiles(scratch));
        Assert.Equal(before, Path.GetTempPath());
    }

    [Fact]
    public void Nothing_is_removed_or_changed_when_anything_else_is_wrong()
    {
        var scratch = AScratch();
        File.WriteAllText(Path.Combine(scratch, "0123456789abcdef0123456789abcdef.keychain"), "left");
        var before = Path.GetTempPath();
        var settings = ADaemons(scratch);

        using var wider = Serving.Prepare(settings, CertificateScope.Dashboard, FromSource, Port, Now);
        using var refused = Serving.Prepare(settings, CertificateScope.Daemon, new LaunchdSocketSet(LaunchdSocketsAnswer.Refused, [], 2), Port, Now);

        Assert.False(wider.MayServe || refused.MayServe);
        Assert.Single(Directory.EnumerateFiles(scratch));
        Assert.Equal(before, Path.GetTempPath());
    }
}
