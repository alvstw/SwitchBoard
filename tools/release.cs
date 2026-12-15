#:property RestorePackagesWithLockFile=false
#:project ../src/foundation/SwitchBoard.Release/SwitchBoard.Release.csproj
#:project ../src/modules/Network/SwitchBoard.Network.Mihomo/SwitchBoard.Network.Mihomo.csproj

// Offline release preparation. Use the installer's v1 parser, signing primitives and trust checks.
using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Mihomo;
using SwitchBoard.Release;

const int ManifestLimit = 256 * 1024;
const int PemLimit = 4096;
const int SignatureLimit = 4096;
const string Usage = """
    Usage: dotnet run --file tools/release.cs -- COMMAND [OPTIONS]

      merge-manifests --arm64-manifest FILE --x64-manifest FILE --out-manifest FILE
      sign-manifest --manifest FILE --private-key-pem FILE --key-id ID --out-sig FILE
      verify-manifest --manifest FILE --signature FILE (--compiled-trust | --public-key-pem FILE)
                      [--required-download-prefix URL]
      generate-channel --manifest FILE --download-url-base URL --sequence N --ttl-hours H
                       --private-key-pem FILE --key-id ID --out-dir DIR
      package-bundle --version VERSION --channel Stable|Beta|Alpha --oldest-upgradable VERSION
                     --rid osx-arm64|osx-x64 --engine-binary PATH --engine-archive-sha256 HEX
                     --out-dir DIR [--notes TEXT] [--private-key-pem FILE --key-id ID]
      generate-dev-keypair --out-dir DIR

    Local files only. Use fresh output paths. No uploads, tags or version file changes.
    generate-channel verifies the adjacent .sig with the supplied signing key and ID.
    Use https://github.com/alvstw/SwitchBoard-releases/releases/download as the base.
    TTL starts at publication. Use --compiled-trust to check the installer’s signing pins.
    package-bundle publishes one RID per directory, offline. Restore for that RID first.
    Supply the SHA-256 of the original .gz and its extracted executable. If the named
    upstream archive is beside the executable its bytes are checked as well.
    generate-dev-keypair creates private.pem (0600) and public.pem (SPKI) for disposable
    rehearsals and tests only. Never use these keys for a release.
    """;

if (args is ["--help"] or ["-h"])
{
    Console.WriteLine(Usage);
    return 0;
}

if (args.Length == 0)
{
    Console.Error.WriteLine(Usage);
    return 2;
}

try
{
    var options = new Dictionary<string, string>(StringComparer.Ordinal);
    for (var i = 1; i < args.Length; i++)
    {
        var option = args[i];
        if (option == "--compiled-trust")
        {
            if (!options.TryAdd("compiled-trust", "true"))
            {
                throw new ArgumentException("Specify --compiled-trust once.");
            }

            continue;
        }

        if (!option.StartsWith("--", StringComparison.Ordinal) || ++i >= args.Length ||
            string.IsNullOrWhiteSpace(args[i]) || !options.TryAdd(option[2..], args[i]))
        {
            throw new ArgumentException("Expected unique --name value pairs.");
        }
    }

    switch (args[0])
    {
        case "generate-dev-keypair":
            Check(["out-dir"]);
            GenerateKeys(options["out-dir"]);
            break;
        case "merge-manifests":
            Check(["arm64-manifest", "x64-manifest", "out-manifest"]);
            MergeManifests(options["arm64-manifest"], options["x64-manifest"], options["out-manifest"]);
            break;
        case "sign-manifest":
            Check(["manifest", "private-key-pem", "key-id", "out-sig"]);
            using (var key = OpenPrivateKey(options["private-key-pem"]))
            {
                var bytes = Read(options["manifest"], ManifestLimit);
                var signature = Sign(bytes, options["key-id"], key);
                WriteNew(options["out-sig"], signature);
            }
            break;
        case "verify-manifest":
            Check(["manifest", "signature"], ["compiled-trust", "public-key-pem", "required-download-prefix"]);
            if (options.ContainsKey("compiled-trust") == options.ContainsKey("public-key-pem"))
            {
                throw new ArgumentException("Specify exactly one of --compiled-trust or --public-key-pem.");
            }

            var sidecar = Read(options["signature"], SignatureLimit);
            var ring = options.TryGetValue("public-key-pem", out var pem)
                ? ReadPublicKeyRing(sidecar, pem)
                : Require(PinnedReleaseTrust.CreateCompiledTrustRing());
            var verified = Verify(Read(options["manifest"], ManifestLimit), sidecar, ring,
                options.GetValueOrDefault("required-download-prefix"));
            Console.WriteLine($"Verified {verified.Version} ({verified.Channel}), {verified.Artifacts.Count} artifact(s).");
            break;
        case "generate-channel":
            Check(["manifest", "download-url-base", "sequence", "ttl-hours", "private-key-pem", "key-id", "out-dir"]);
            GenerateChannel(options);
            break;
        case "package-bundle":
            Check(["version", "channel", "oldest-upgradable", "rid", "engine-binary", "engine-archive-sha256", "out-dir"],
                ["notes", "private-key-pem", "key-id"]);
            if (options.ContainsKey("private-key-pem") != options.ContainsKey("key-id"))
            {
                throw new ArgumentException("Supply --private-key-pem and --key-id together.");
            }

            Package(options);
            break;
        default:
            throw new ArgumentException("Unknown command. Run with --help.");
    }

    return 0;

    void Check(string[] required, string[]? optional = null)
    {
        foreach (var name in required)
        {
            if (!options.ContainsKey(name))
            {
                throw new ArgumentException($"Missing --{name}.");
            }
        }

        if (options.Keys.Except(required).Except(optional ?? []).Any())
        {
            throw new ArgumentException("Unexpected option. Run with --help.");
        }
    }
}
catch (Exception error) when (error is CryptographicException or JsonException or DecoderFallbackException)
{
    Console.Error.WriteLine("Invalid signing key or JSON document.");
    return 1;
}
catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
                              ArgumentException or InvalidOperationException or Win32Exception or NotSupportedException)
{
    Console.Error.WriteLine(error.Message);
    return 1;
}

static T Require<T>(Result<T> result) =>
    result.IsSuccess ? result.Value : throw new InvalidDataException(result.Error.Message);

static byte[] Read(string path, int limit)
{
    using var stream = File.OpenRead(path);
    if (stream.Length < 1 || stream.Length > limit)
    {
        throw new InvalidDataException($"Expected 1 to {limit} bytes in {path}.");
    }

    var bytes = new byte[stream.Length];
    stream.ReadExactly(bytes);
    if (stream.ReadByte() != -1)
    {
        throw new IOException($"File changed while reading {path}.");
    }

    return bytes;
}

static void WriteNew(string path, ReadOnlySpan<byte> bytes, bool secret = false)
{
    // Create the private key with owner-only access from its very first byte. Never follow an existing link.
    var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
    const UnixFileMode ownerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    if (secret)
    {
        options.UnixCreateMode = ownerOnly;
    }

    using (var output = new FileStream(path, options))
    {
        output.Write(bytes);
    }

    if (secret && File.GetUnixFileMode(path) != ownerOnly)
    {
        throw new IOException("Expected mode 0600 on the private key.");
    }

    var saved = Read(path, bytes.Length);
    try
    {
        if (!CryptographicOperations.FixedTimeEquals(saved, bytes))
        {
            throw new IOException($"Read-back check failed for {path}.");
        }
    }
    finally
    {
        if (secret)
        {
            CryptographicOperations.ZeroMemory(saved);
        }
    }
}

static void GenerateKeys(string directory)
{
    Directory.CreateDirectory(directory);
    using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
    var pem = Encoding.ASCII.GetBytes(key.ExportPkcs8PrivateKeyPem());
    try
    {
        WriteNew(Path.Combine(directory, "private.pem"), pem, secret: true);
        WriteNew(Path.Combine(directory, "public.pem"), Encoding.ASCII.GetBytes(key.ExportSubjectPublicKeyInfoPem()));
    }
    finally
    {
        CryptographicOperations.ZeroMemory(pem);
    }

    Console.WriteLine("Created disposable rehearsal keys. Never use them for production signing.");
}

static ECDsa OpenPrivateKey(string path)
{
    var pem = Read(path, PemLimit);
    var chars = Encoding.ASCII.GetChars(pem);
    var key = ECDsa.Create();
    try
    {
        var text = chars.AsSpan().Trim();
        if (!PemEncoding.TryFind(text, out var fields) || text[fields.Location].Length != text.Length ||
            !(text[fields.Label].SequenceEqual("PRIVATE KEY") || text[fields.Label].SequenceEqual("EC PRIVATE KEY")))
        {
            throw new InvalidDataException("Expected exactly one unencrypted P-384 private key.");
        }

        key.ImportFromPem(text);
        return key;
    }
    catch
    {
        key.Dispose();
        throw;
    }
    finally
    {
        CryptographicOperations.ZeroMemory(pem);
        Array.Clear(chars);
    }
}

static ReleaseTrustRing ReadPublicKeyRing(byte[] signature, string path)
{
    // Only an explicit rehearsal key can take its identifier from the sidecar.
    var document = JsonSerializer.Deserialize(signature, ReleaseJsonContext.Default.ReleaseSignatureDocument)
        ?? throw new InvalidDataException("Missing signature document.");
    return Require(PinnedReleaseTrust.CreatePinnedTrustRing(document.KeyId, Encoding.UTF8.GetString(Read(path, PemLimit))));
}

static ReleaseTrustRing SigningRing(string id, ECDsa key) =>
    Require(ReleaseSigningPublicKey.CreateFromSpkiDer(id, key.ExportSubjectPublicKeyInfo())
        .Bind(publicKey => ReleaseTrustRing.Create(publicKey)));

// SECURITY INVARIANT: INV-SIGNED-RELEASES. Verify the same bounded snapshot that supplies the parsed fields.
static ReleaseManifest Verify(byte[] bytes, byte[] signature, ReleaseTrustRing ring, string? prefix = null)
{
    var manifest = Require(ReleaseSignatureVerifier.VerifyManifest(bytes, signature, ring));
    var freshness = manifest.ValidateChannelFreshness(TimeProvider.System.GetUtcNow(), requiredDownloadUrlPrefix: prefix);
    if (freshness.IsFailure)
    {
        throw new InvalidDataException(freshness.Error.Message);
    }

    return manifest;
}

static byte[] Sign(byte[] bytes, string id, ECDsa key)
{
    // ECDSA-P384-SHA384, 96-byte IEEE P1363. Never reserialize caller-supplied bytes.
    var signature = Require(ReleaseSignatureVerifier.SignManifestForTooling(bytes, id, key));
    Verify(bytes, signature, SigningRing(id, key));
    return signature;
}

static byte[] Serialize(ReleaseManifestDocument manifest) =>
    JsonSerializer.SerializeToUtf8Bytes(manifest, ReleaseJsonContext.Default.ReleaseManifestDocument);

static void MergeManifests(string arm64Path, string x64Path, string output)
{
    var arm = ReadBundle(arm64Path, "osx-arm64");
    var intel = ReadBundle(x64Path, "osx-x64");
    if (arm.Version != intel.Version || arm.Channel != intel.Channel ||
        arm.OldestUpgradable != intel.OldestUpgradable || arm.ReleaseNotesSummary != intel.ReleaseNotesSummary)
    {
        throw new InvalidDataException("Release versions, channels, oldest upgradable versions and notes must match.");
    }

    // SECURITY INVARIANT: INV-SIGNED-RELEASES. Both bundles must carry the same validated dashboard.
    if (arm.Artifacts[0].DashboardAssets is not { } assets ||
        intel.Artifacts[0].DashboardAssets is not { } other || !assets.SequenceEqual(other))
    {
        throw new InvalidDataException("Both bundles must include identical dashboard asset manifests.");
    }

    var bytes = Serialize(new ReleaseManifestDocument(1, arm.Version, arm.Channel, arm.OldestUpgradable,
        TimeProvider.System.GetUtcNow(), [arm.Artifacts[0], intel.Artifacts[0]], arm.ReleaseNotesSummary));
    Require(ReleaseManifest.ParseAndValidate(bytes));
    var temporary = $"{output}.{Guid.NewGuid():N}.tmp";
    try
    {
        WriteNew(temporary, bytes);
        File.Move(temporary, output);
    }
    finally
    {
        File.Delete(temporary);
    }

    Console.WriteLine($"Merged {arm.Version} ({arm.Channel}) for osx-arm64 and osx-x64.");

    static ReleaseManifestDocument ReadBundle(string path, string rid)
    {
        // ParseAndValidate requires schema 1 and validates each supplied dashboard entry.
        var document = Require(ReleaseManifest.ParseAndValidate(Read(path, ManifestLimit))).Document;
        if (document.Artifacts is not [var artifact] || artifact.RuntimeIdentifier != rid ||
            document.ManifestSequence is not null || document.ExpiresAtUtc is not null || artifact.DownloadUrl is not null)
        {
            throw new InvalidDataException($"Expected a single {rid} bundle manifest without channel metadata.");
        }

        return document;
    }
}

static void GenerateChannel(Dictionary<string, string> options)
{
    var path = options["manifest"];
    var id = options["key-id"];
    using var key = OpenPrivateKey(options["private-key-pem"]);
    var source = Verify(Read(path, ManifestLimit), Read(Path.ChangeExtension(path, ".sig"), SignatureLimit), SigningRing(id, key));
    if (!long.TryParse(options["sequence"], NumberStyles.None, CultureInfo.InvariantCulture, out var sequence) ||
        sequence <= 0 || !int.TryParse(options["ttl-hours"], NumberStyles.None, CultureInfo.InvariantCulture, out var hours) ||
        hours <= 0)
    {
        throw new ArgumentException("Sequence and TTL hours must be positive integers.");
    }

    var prefix = options["download-url-base"].TrimEnd('/') + "/";
    if (!Uri.TryCreate(prefix, UriKind.Absolute, out var origin) || origin.AbsoluteUri != prefix ||
        origin.Segments is not ["/", var owner, var repository, "releases/", "download/"] ||
        owner.Length <= 1 || repository.Length <= 1 || prefix.Contains('%'))
    {
        throw new ArgumentException("Expected https://github.com/OWNER/REPO/releases/download.");
    }

    var channel = source.Document with
    {
        ManifestSequence = sequence,
        ExpiresAtUtc = source.PublishedAtUtc.AddHours(hours),
        Artifacts = source.Artifacts.Select(item => item with
        {
            DownloadUrl = $"{prefix}v{source.Version}/{item.ZipFileName}",
        }).ToArray(),
    };
    var bytes = Serialize(channel);
    var signature = Sign(bytes, id, key);
    var directory = Directory.CreateDirectory(Path.Combine(options["out-dir"], "channels"));
    var name = Path.Combine(directory.FullName, source.Channel.ToString().ToLowerInvariant());
    WriteNew(name + ".json", bytes);
    WriteNew(name + ".sig", signature);
    Console.WriteLine($"Signed {name}.json, sequence {sequence}.");
}

static void Package(Dictionary<string, string> options)
{
    var version = Require(ReleaseVersion.Parse(options["version"]));
    var oldest = Require(ReleaseVersion.Parse(options["oldest-upgradable"]));
    if (!version.IsPublishable || !oldest.IsPublishable || oldest > version ||
        options["channel"] != version.NaturalChannel.ToString())
    {
        throw new ArgumentException("Expected a publishable version, matching channel and eligible oldest version.");
    }

    var rid = options["rid"];
    if (!MihomoReleaseCatalog.TryGetByRuntimeIdentifier(rid, out var engine) ||
        options["engine-archive-sha256"] != engine.ArchiveSha256Hex)
    {
        throw new InvalidDataException("The runtime or upstream engine archive SHA-256 does not match the catalogue.");
    }

    if (AppContext.GetData("EntryPointFilePath") is not string file ||
        Path.GetDirectoryName(Path.GetDirectoryName(Path.GetFullPath(file))) is not { } repository ||
        !File.Exists(Path.Combine(repository, "SwitchBoard.slnx")))
    {
        throw new IOException("Cannot locate SwitchBoard.slnx above the tools directory.");
    }

    var output = Directory.CreateDirectory(options["out-dir"]);
    var zipName = $"switchboard-{version}-{rid}.zip";
    var manifestPath = Path.Combine(output.FullName, "release-manifest.json");
    var signaturePath = Path.ChangeExtension(manifestPath, ".sig");
    var zipPath = Path.Combine(output.FullName, zipName);
    if (File.Exists(manifestPath) || File.Exists(signaturePath) || File.Exists(zipPath))
    {
        throw new IOException("Release output already exists. Use a fresh directory for each RID.");
    }

    var scratch = output.CreateSubdirectory($".package-{Guid.NewGuid():N}");
    try
    {
        var stage = scratch.CreateSubdirectory("stage").FullName;
        Directory.CreateDirectory(Path.Combine(stage, "bin"));
        Directory.CreateDirectory(Path.Combine(stage, "engine"));
        Directory.CreateDirectory(Path.Combine(stage, "documents"));
        Directory.CreateDirectory(Path.Combine(stage, "dashboard"));
        const string engineName = "engine/mihomo";
        var binary = Path.GetFullPath(options["engine-binary"]);
        var archive = Path.Combine(Path.GetDirectoryName(binary)!, engine.ArchiveFileName);
        if (File.Exists(archive) && Digest(archive) != (engine.ArchiveSizeBytes, engine.ArchiveSha256Hex))
        {
            throw new InvalidDataException("Upstream engine archive bytes do not match the catalogue.");
        }

        // SECURITY INVARIANT: INV-ENGINE-PINNED. These independent executable pins were measured after
        // authenticating and decompressing the two catalogue archives for mihomo v1.19.35.
        var expected = rid == "osx-arm64"
            ? (56_733_090L, "059cdc6ea7b10b4fdbf61be6541160a833a095f53ba1618aec3363a8c37c0f05")
            : (60_832_800L, "83649fde02efe951e6256e67b657ee69784984480fe9c98710fc599a2ece1c7d");
        if (engine.Version != "v1.19.35" || new FileInfo(binary).Length != expected.Item1)
        {
            throw new InvalidDataException("Unexpected engine version or executable size.");
        }

        var stagedEngine = Path.Combine(stage, engineName);
        File.Copy(binary, stagedEngine);
        var engineDigest = Digest(stagedEngine);
        if (engineDigest != expected)
        {
            throw new InvalidDataException("Engine executable SHA-256 does not match the pinned release.");
        }

        string[] shippedDocs =
        [
            "documents/THIRD-PARTY-LICENSES.md",
            "documents/INSTALL.md",
            "documents/OPERATING.md",
            "documents/LEGACY-UNINSTALL.md",
            "documents/ENGINE-PROJECTION.md",
        ];
        var summary = options.GetValueOrDefault("notes");
        if (summary?.Contains("AGENTS.md", StringComparison.OrdinalIgnoreCase) == true)
        {
            throw new InvalidDataException("Release documents must not refer to repository instructions.");
        }

        foreach (var doc in shippedDocs)
        {
            var docPath = Path.Combine(repository, "release", doc);
            var text = File.ReadAllText(docPath);
            if (text.Contains("AGENTS.md", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("Release documents must not refer to repository instructions.");
            }

            File.Copy(docPath, Path.Combine(stage, doc));
        }

        const string notes = "documents/RELEASE-NOTES.md";
        File.WriteAllText(Path.Combine(stage, notes), $"# SwitchBoard {version}\n\n{summary}\n");

        const string installer = "bin/switchboard-installer";
        const string root = "bin/switchboard-root";
        const string cli = "bin/switchboard";
        const string daemon = "bin/switchboard-daemon";
        Publish("executables-rootful", "Installer", installer);
        Publish("executables-rootful", "Root", root);
        Publish("executables", "Cli", cli);
        Publish("executables", "Daemon", daemon);
        var dashboardNames = BuildAndStageDashboard(repository, stage);

        string[] names = [cli, daemon, installer, root, notes, .. shippedDocs, engineName, .. dashboardNames];
        var files = names.ToDictionary(name => name, name => Digest(Path.Combine(stage, name)));
        if (files[engineName] != engineDigest)
        {
            throw new InvalidDataException("The staged engine changed during publication.");
        }

        var temporaryZip = Path.Combine(scratch.FullName, zipName);
        CreateZip(temporaryZip, stage, names);
        var zip = Digest(temporaryZip);
        VerifyZip(temporaryZip, files);
        var dashboardAssets = dashboardNames
            .Select(name => new ReleaseAssetRecord(name, files[name].Size, files[name].Hash))
            .ToArray();
        var artifact = new ReleaseArtifactRecord(rid, zipName, zip.Size, zip.Hash,
            files[installer].Hash, files[root].Hash, files[daemon].Hash, files[cli].Hash,
            engine.Version, engine.ArchiveSha256Hex, engineDigest.Hash, engineDigest.Size,
            DashboardAssets: dashboardAssets);
        var bytes = Serialize(new ReleaseManifestDocument(1, version.ToString(), version.NaturalChannel,
            oldest.ToString(), TimeProvider.System.GetUtcNow(), [artifact], summary));
        Require(ReleaseManifest.ParseAndValidate(bytes));
        byte[]? signature = null;
        if (options.TryGetValue("private-key-pem", out var pem))
        {
            using var key = OpenPrivateKey(pem);
            signature = Sign(bytes, options["key-id"], key);
        }

        File.Move(temporaryZip, zipPath);
        if (Digest(zipPath) != zip)
        {
            throw new IOException("The output zip changed after verification.");
        }

        if (signature is not null)
        {
            WriteNew(signaturePath, signature);
        }

        WriteNew(manifestPath, bytes);
        Console.WriteLine($"Verified {zipName} ({zip.Size} bytes), SHA-256 {zip.Hash}.");

        void Publish(string group, string program, string relativePath)
        {
            var project = $"SwitchBoard.{program}";
            var destination = Path.Combine(scratch.FullName, program);
            var start = new ProcessStartInfo("dotnet") { WorkingDirectory = repository, UseShellExecute = false };
            string[] common = ["publish", $"src/{group}/{project}/{project}.csproj", "--no-restore",
                "-c", "Release", "-r", rid, "--output", destination, $"-p:Version={version}"];
            // All four SwitchBoard executables publish as standalone Native AOT Mach-O binaries.
            string[] mode = ["-p:PublishAot=true"];
            foreach (var argument in common.Concat(mode))
            {
                start.ArgumentList.Add(argument);
            }

            using var process = Process.Start(start) ?? throw new IOException($"Could not publish {project}.");
            process.WaitForExit();
            if (process.ExitCode != 0)
            {
                throw new IOException($"Publishing {project} for {rid} failed with exit {process.ExitCode}. Check the offline RID restore.");
            }

            var published = Path.Combine(destination, Path.GetFileName(relativePath));
            using var stream = File.OpenRead(published);
            Span<byte> header = stackalloc byte[32];
            stream.ReadExactly(header);
            if (stream.Length > 256 * 1024 * 1024 || BinaryPrimitives.ReadUInt32LittleEndian(header) != 0xFEEDFACF ||
                BinaryPrimitives.ReadUInt32LittleEndian(header[4..]) != (rid == "osx-arm64" ? 0x0100000Cu : 0x01000007u) ||
                BinaryPrimitives.ReadUInt32LittleEndian(header[12..]) != 2)
            {
                throw new InvalidDataException($"Expected a {rid} Mach-O executable up to 256 MiB for {project}.");
            }

            File.Copy(published, Path.Combine(stage, relativePath));
        }
    }
    finally
    {
        scratch.Delete(recursive: true);
    }
}

static string[] BuildAndStageDashboard(string repository, string stage)
{
    var dashboardDir = Path.Combine(repository, "dashboard");
    if (!File.Exists(Path.Combine(dashboardDir, "package.json")))
    {
        throw new InvalidDataException("Cannot locate dashboard/package.json.");
    }

    if (!Directory.Exists(Path.Combine(dashboardDir, "node_modules")))
    {
        RunNpm(dashboardDir, "ci", "--no-audit", "--no-fund");
    }

    RunNpm(dashboardDir, "run", "build");
    var distDir = Path.Combine(dashboardDir, "dist");
    if (!Directory.Exists(distDir))
    {
        throw new InvalidDataException("Dashboard build did not produce dashboard/dist.");
    }

    var names = new List<string>();
    CollectDashboardFiles(distDir, distDir, stage, names);
    names.Sort(StringComparer.Ordinal);
    if (!names.Contains("dashboard/index.html", StringComparer.Ordinal))
    {
        throw new InvalidDataException("Dashboard build did not produce dashboard/index.html.");
    }

    return [.. names];

    static void CollectDashboardFiles(string rootDist, string currentDir, string stage, List<string> names)
    {
        foreach (var entry in Directory.EnumerateFileSystemEntries(currentDir).OrderBy(static path => path, StringComparer.Ordinal))
        {
            var attributes = File.GetAttributes(entry);
            if (attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                throw new InvalidDataException($"Refusing symbolic link in dashboard build output: {entry}");
            }

            if (attributes.HasFlag(FileAttributes.Directory))
            {
                CollectDashboardFiles(rootDist, entry, stage, names);
                continue;
            }

            var relative = "dashboard/" + Path.GetRelativePath(rootDist, entry).Replace('\\', '/');
            var destination = Path.Combine(stage, relative);
            Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
            File.Copy(entry, destination);
            names.Add(relative);
        }
    }

    static void RunNpm(string workingDirectory, params string[] arguments)
    {
        var start = new ProcessStartInfo("npm") { WorkingDirectory = workingDirectory, UseShellExecute = false };
        foreach (var argument in arguments)
        {
            start.ArgumentList.Add(argument);
        }

        using var process = Process.Start(start) ?? throw new IOException("Could not start npm.");
        process.WaitForExit();
        if (process.ExitCode != 0)
        {
            throw new IOException($"npm {string.Join(' ', arguments)} exited with {process.ExitCode}.");
        }
    }
}

static (long Size, string Hash) Digest(string path)
{
    using var file = File.OpenRead(path);
    return (file.Length, Convert.ToHexStringLower(SHA256.HashData(file)));
}

static void CreateZip(string path, string stage, string[] names)
{
    using var zip = ZipFile.Open(path, ZipArchiveMode.Create);
    foreach (var name in names)
    {
        var entry = zip.CreateEntry(name, CompressionLevel.Optimal);
        entry.LastWriteTime = new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero);
        // Regular file, mode 0644 for documents and dashboard assets, and 0755 for executables.
        var readOnlyFile = name.StartsWith("documents/", StringComparison.Ordinal) ||
            name.StartsWith("dashboard/", StringComparison.Ordinal);
        entry.ExternalAttributes = (readOnlyFile ? 0x81A4 : 0x81ED) << 16;
        using var source = File.OpenRead(Path.Combine(stage, name));
        using var destination = entry.Open();
        source.CopyTo(destination);
    }
}

static void VerifyZip(string path, Dictionary<string, (long Size, string Hash)> expected)
{
    using var zip = ZipFile.OpenRead(path);
    if (zip.Entries.Count != expected.Count)
    {
        throw new InvalidDataException("Unexpected ZIP entry count.");
    }

    foreach (var (name, digest) in expected)
    {
        var entry = zip.GetEntry(name) ?? throw new InvalidDataException($"Missing ZIP entry {name}.");
        using var stream = entry.Open();
        if (entry.Length != digest.Size || Convert.ToHexStringLower(SHA256.HashData(stream)) != digest.Hash)
        {
            throw new InvalidDataException($"ZIP entry does not match the staged file: {name}.");
        }
    }
}
