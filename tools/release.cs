#:property RestorePackagesWithLockFile=false
#:project ../src/foundation/SwitchBoard.Release/SwitchBoard.Release.csproj
#:project ../src/modules/Network/SwitchBoard.Network.Mihomo/SwitchBoard.Network.Mihomo.csproj

// Offline release preparation. Uses SwitchBoard.Release schema v2 (inner BundleManifest + outer ChannelManifest).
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

      stage-bundle --version VERSION --channel Stable|Beta|Alpha --oldest-upgradable VERSION
                   --rid osx-arm64|osx-x64 --engine-binary PATH --engine-archive-sha256 HEX
                   --out-dir DIR [--notes TEXT]
      seal-release --arm64-dir DIR --x64-dir DIR --download-url-base URL --sequence N
                   --ttl-hours H --private-key-pem FILE --key-id ID --out-dir DIR
      sign-bundle  --bundle-dir DIR --private-key-pem FILE --key-id ID --out-zip FILE [--sequence N]
      verify-bundle --path ZIP_OR_DIR (--compiled-trust | --public-key-pem FILE)
      verify-channel --manifest FILE --signature FILE (--compiled-trust | --public-key-pem FILE)
                     [--required-download-prefix URL]
      generate-dev-keypair --out-dir DIR

    Local files only. Use fresh output paths. No uploads, tags or version file changes.
    stage-bundle builds Native AOT binaries, dashboard, docs, and unsigned manifest.json for one RID.
    seal-release verifies both staged RIDs, signs in-bundle manifest.json/manifest.sig, packs both
    self-contained release .zip archives, signs channels/<channel>.{json,sig}, and writes SHA256SUMS.txt.
    Use https://github.com/alvstw/SwitchBoard-releases/releases/download as the download URL base.
    generate-dev-keypair creates private.pem (0600) and public.pem (SPKI) for disposable rehearsals only.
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
        case "stage-bundle":
            Check(["version", "channel", "oldest-upgradable", "rid", "engine-binary", "engine-archive-sha256", "out-dir"],
                ["notes"]);
            StageBundle(options);
            break;
        case "seal-release":
            Check(["arm64-dir", "x64-dir", "download-url-base", "sequence", "ttl-hours", "private-key-pem", "key-id", "out-dir"]);
            SealRelease(options);
            break;
        case "sign-bundle":
            Check(["bundle-dir", "private-key-pem", "key-id", "out-zip"], ["sequence"]);
            SignSingleBundle(options);
            break;
        case "verify-bundle":
            Check(["path"], ["compiled-trust", "public-key-pem"]);
            VerifyBundleCommand(options);
            break;
        case "verify-channel":
            Check(["manifest", "signature"], ["compiled-trust", "public-key-pem", "required-download-prefix"]);
            VerifyChannelCommand(options);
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

static void RequireUnit(UnitResult result)
{
    if (result.IsFailure)
    {
        throw new InvalidDataException(result.Error.Message);
    }
}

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

static ReleaseTrustRing ResolveTrustRing(Dictionary<string, string> options, byte[] signature)
{
    if (options.ContainsKey("compiled-trust") == options.ContainsKey("public-key-pem"))
    {
        throw new ArgumentException("Specify exactly one of --compiled-trust or --public-key-pem.");
    }

    if (options.TryGetValue("public-key-pem", out var pem))
    {
        var document = JsonSerializer.Deserialize(signature, ReleaseJsonContext.Default.ReleaseSignatureDocument)
            ?? throw new InvalidDataException("Missing signature document.");
        return Require(PinnedReleaseTrust.CreatePinnedTrustRing(document.KeyId, Encoding.UTF8.GetString(Read(pem, PemLimit))));
    }

    return Require(PinnedReleaseTrust.CreateCompiledTrustRing());
}

static ReleaseTrustRing SigningRing(string id, ECDsa key) =>
    Require(ReleaseSigningPublicKey.CreateFromSpkiDer(id, key.ExportSubjectPublicKeyInfo())
        .Bind(publicKey => ReleaseTrustRing.Create(publicKey)));

static byte[] SignBytes(byte[] bytes, string id, ECDsa key) =>
    Require(ReleaseSignatureVerifier.SignManifestForTooling(bytes, id, key));

static byte[] SerializeBundle(BundleManifestDocument manifest) =>
    JsonSerializer.SerializeToUtf8Bytes(manifest, ReleaseJsonContext.Default.BundleManifestDocument);

static byte[] SerializeChannel(ChannelManifestDocument manifest) =>
    JsonSerializer.SerializeToUtf8Bytes(manifest, ReleaseJsonContext.Default.ChannelManifestDocument);

static void VerifyChannelCommand(Dictionary<string, string> options)
{
    var manifestBytes = Read(options["manifest"], ManifestLimit);
    var sigBytes = Read(options["signature"], SignatureLimit);
    var ring = ResolveTrustRing(options, sigBytes);
    var verified = Require(ReleaseSignatureVerifier.VerifyChannelManifest(manifestBytes, sigBytes, ring));
    RequireUnit(verified.ValidateFreshness(TimeProvider.System.GetUtcNow(),
        requiredDownloadUrlPrefix: options.GetValueOrDefault("required-download-prefix")));
    Console.WriteLine($"Verified channel {verified.Version} ({verified.Channel}, seq {verified.ManifestSequence}), {verified.Artifacts.Count} artifact(s).");
}

static void VerifyBundleCommand(Dictionary<string, string> options)
{
    var path = Path.GetFullPath(options["path"]);
    if (File.Exists(path))
    {
        using var zip = ZipFile.OpenRead(path);
        var entries = NormalizeZipEntries(zip);
        var manifestBytes = ReadZipEntry(entries, BundleManifest.FileName, ManifestLimit);
        var sigBytes = ReadZipEntry(entries, BundleManifest.SignatureFileName, SignatureLimit);
        var ring = ResolveTrustRing(options, sigBytes);
        var verified = Require(ReleaseSignatureVerifier.VerifyBundleManifest(manifestBytes, sigBytes, ring));
        foreach (var (rel, expectedHash, expectedSize) in ExpectedPayloadFiles(verified.Artifact))
        {
            var data = ReadZipEntry(entries, rel, 256 * 1024 * 1024);
            if (expectedSize.HasValue && data.Length != expectedSize.Value)
            {
                throw new InvalidDataException($"Size mismatch for {rel}.");
            }

            if (Convert.ToHexStringLower(SHA256.HashData(data)) != expectedHash)
            {
                throw new InvalidDataException($"Digest mismatch for {rel}.");
            }
        }

        Console.WriteLine($"Verified bundle archive {verified.Version} ({verified.Channel}, {verified.Artifact.RuntimeIdentifier}).");
        return;
    }

    if (!Directory.Exists(path))
    {
        throw new IOException($"Bundle path not found: {path}");
    }

    var dirManifest = Read(Path.Combine(path, BundleManifest.FileName), ManifestLimit);
    var dirSig = Read(Path.Combine(path, BundleManifest.SignatureFileName), SignatureLimit);
    var dirRing = ResolveTrustRing(options, dirSig);
    var bundle = Require(ReleaseSignatureVerifier.VerifyBundleManifest(dirManifest, dirSig, dirRing));
    foreach (var (rel, expectedHash, expectedSize) in ExpectedPayloadFiles(bundle.Artifact))
    {
        var digest = Digest(Path.Combine(path, rel));
        if ((expectedSize.HasValue && digest.Size != expectedSize.Value) || digest.Hash != expectedHash)
        {
            throw new InvalidDataException($"Digest or size mismatch for {rel}.");
        }
    }

    Console.WriteLine($"Verified bundle directory {bundle.Version} ({bundle.Channel}, {bundle.Artifact.RuntimeIdentifier}).");
}

static IEnumerable<(string RelativePath, string Sha256Hex, long? SizeBytes)> ExpectedPayloadFiles(BundleArtifactRecord artifact)
{
    yield return ("bin/switchboard-installer", artifact.InstallerBinarySha256Hex, null);
    yield return ("bin/switchboard-root", artifact.RootBinarySha256Hex, null);
    yield return ("bin/switchboard-daemon", artifact.DaemonBinarySha256Hex, null);
    yield return ("bin/switchboard", artifact.CliBinarySha256Hex, null);
    yield return ("engine/mihomo", artifact.EngineBinarySha256Hex, artifact.EngineBinarySizeBytes);
    if (artifact.DashboardAssets is { } assets)
    {
        foreach (var asset in assets)
        {
            yield return (asset.RelativePath, asset.Sha256Hex, asset.SizeBytes);
        }
    }
}

static void StageBundle(Dictionary<string, string> options)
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

    var output = Path.GetFullPath(options["out-dir"]);
    if (Directory.Exists(output) && Directory.EnumerateFileSystemEntries(output).Any())
    {
        throw new IOException("Stage output directory already exists and is non-empty.");
    }

    Directory.CreateDirectory(output);
    var scratch = Directory.CreateTempSubdirectory("sb-stage-");
    try
    {
        Directory.CreateDirectory(Path.Combine(output, "bin"));
        Directory.CreateDirectory(Path.Combine(output, "engine"));
        Directory.CreateDirectory(Path.Combine(output, "documents"));
        Directory.CreateDirectory(Path.Combine(output, "dashboard"));

        const string engineName = "engine/mihomo";
        var binary = Path.GetFullPath(options["engine-binary"]);
        var archive = Path.Combine(Path.GetDirectoryName(binary)!, engine.ArchiveFileName);
        if (File.Exists(archive) && Digest(archive) != (engine.ArchiveSizeBytes, engine.ArchiveSha256Hex))
        {
            throw new InvalidDataException("Upstream engine archive bytes do not match the catalogue.");
        }

        // SECURITY INVARIANT: INV-ENGINE-PINNED. Independent executable pins for mihomo v1.19.35.
        var expected = rid == "osx-arm64"
            ? (56_733_090L, "059cdc6ea7b10b4fdbf61be6541160a833a095f53ba1618aec3363a8c37c0f05")
            : (60_832_800L, "83649fde02efe951e6256e67b657ee69784984480fe9c98710fc599a2ece1c7d");
        if (engine.Version != "v1.19.35" || new FileInfo(binary).Length != expected.Item1)
        {
            throw new InvalidDataException("Unexpected engine version or executable size.");
        }

        var stagedEngine = Path.Combine(output, engineName);
        File.Copy(binary, stagedEngine);
        var engineDigest = Digest(stagedEngine);
        if (engineDigest != expected)
        {
            throw new InvalidDataException("Engine executable SHA-256 does not match the pinned release.");
        }

        var summary = options.GetValueOrDefault("notes") ?? $"SwitchBoard {version}";
        if (summary.Contains("AGENTS.md", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException("Release notes must not refer to repository instructions.");
        }

        // Bundle top-level README.md plus user guides and license notices inside documents/.
        CopyCheckedDoc(Path.Combine(repository, "release", "documents", "README.md"), Path.Combine(output, "README.md"));
        CopyCheckedDoc(Path.Combine(repository, "LICENSE"), Path.Combine(output, "documents/LICENSE.md"));
        CopyCheckedDoc(Path.Combine(repository, "NOTICE"), Path.Combine(output, "documents/NOTICE.md"));
        string[] shippedDocs =
        [
            "documents/THIRD-PARTY-LICENSES.md",
            "documents/INSTALL.md",
            "documents/OPERATING.md",
            "documents/LEGACY-UNINSTALL.md",
            "documents/ENGINE-POLICY.md",
        ];
        foreach (var doc in shippedDocs)
        {
            CopyCheckedDoc(Path.Combine(repository, "release", doc), Path.Combine(output, doc));
        }

        File.WriteAllText(Path.Combine(output, "documents/RELEASE-NOTES.md"), $"# SwitchBoard {version}\n\n{summary}\n");

        const string installer = "bin/switchboard-installer";
        const string root = "bin/switchboard-root";
        const string cli = "bin/switchboard";
        const string daemon = "bin/switchboard-daemon";
        Publish("executables-rootful", "Installer", installer);
        Publish("executables-rootful", "Root", root);
        Publish("executables", "Cli", cli);
        Publish("executables", "Daemon", daemon);
        var dashboardNames = BuildAndStageDashboard(repository, output);

        var dashboardAssets = dashboardNames
            .Select(name =>
            {
                var d = Digest(Path.Combine(output, name));
                return new ReleaseAssetRecord(name, d.Size, d.Hash);
            })
            .ToArray();

        var artifact = new BundleArtifactRecord(
            rid,
            Digest(Path.Combine(output, installer)).Hash,
            Digest(Path.Combine(output, root)).Hash,
            Digest(Path.Combine(output, daemon)).Hash,
            Digest(Path.Combine(output, cli)).Hash,
            engine.Version,
            engine.ArchiveSha256Hex,
            engineDigest.Hash,
            engineDigest.Size,
            DashboardAssets: dashboardAssets);
        var bytes = SerializeBundle(new BundleManifestDocument(
            BundleManifest.CurrentSchemaVersion,
            version.ToString(),
            version.NaturalChannel,
            oldest.ToString(),
            TimeProvider.System.GetUtcNow(),
            artifact,
            summary));
        Require(BundleManifest.ParseAndValidate(bytes));
        WriteNew(Path.Combine(output, BundleManifest.FileName), bytes);
        Console.WriteLine($"Staged {version} ({rid}) in {output}.");

        void Publish(string group, string program, string relativePath)
        {
            var project = $"SwitchBoard.{program}";
            var destination = Path.Combine(scratch.FullName, program);
            var start = new ProcessStartInfo("dotnet") { WorkingDirectory = repository, UseShellExecute = false };
            string[] common = ["publish", $"src/{group}/{project}/{project}.csproj", "--no-restore",
                "-c", "Release", "-r", rid, "--output", destination, $"-p:Version={version}", "-p:PublishAot=true"];
            foreach (var argument in common)
            {
                start.ArgumentList.Add(argument);
            }

            using var process = Process.Start(start) ?? throw new IOException($"Could not publish {project}.");
            process.WaitForExit();
            if (process.ExitCode != 0)
            {
                throw new IOException($"Publishing {project} for {rid} failed with exit {process.ExitCode}.");
            }

            var published = Path.Combine(destination, Path.GetFileName(relativePath));
            VerifyMachO(published, rid, project);
            File.Copy(published, Path.Combine(output, relativePath));
        }
    }
    finally
    {
        scratch.Delete(recursive: true);
    }
}

static void SignSingleBundle(Dictionary<string, string> options)
{
    var dir = Path.GetFullPath(options["bundle-dir"]);
    var outZip = Path.GetFullPath(options["out-zip"]);
    if (File.Exists(outZip))
    {
        throw new IOException($"Output archive already exists: {outZip}");
    }

    long? sequence = null;
    if (options.TryGetValue("sequence", out var seqText))
    {
        if (!long.TryParse(seqText, NumberStyles.None, CultureInfo.InvariantCulture, out var parsedSeq) || parsedSeq <= 0)
        {
            throw new ArgumentException("Sequence must be a positive integer.");
        }

        sequence = parsedSeq;
    }

    var id = options["key-id"];
    using var key = OpenPrivateKey(options["private-key-pem"]);
    var ring = SigningRing(id, key);
    var staged = Require(BundleManifest.ParseAndValidate(Read(Path.Combine(dir, BundleManifest.FileName), ManifestLimit)));
    var finalizedDoc = staged.Document with
    {
        PublishedAtUtc = TimeProvider.System.GetUtcNow(),
        ManifestSequence = sequence ?? staged.ManifestSequence,
    };
    var (zipSize, zipHash) = SealAndPackBundle(dir, finalizedDoc, id, key, ring, outZip);
    Console.WriteLine($"Signed and packed {Path.GetFileName(outZip)} ({zipSize} bytes), SHA-256 {zipHash}.");
}

static void SealRelease(Dictionary<string, string> options)
{
    var armDir = Path.GetFullPath(options["arm64-dir"]);
    var x64Dir = Path.GetFullPath(options["x64-dir"]);
    var outDir = Path.GetFullPath(options["out-dir"]);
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

    var arm = Require(BundleManifest.ParseAndValidate(Read(Path.Combine(armDir, BundleManifest.FileName), ManifestLimit)));
    var x64 = Require(BundleManifest.ParseAndValidate(Read(Path.Combine(x64Dir, BundleManifest.FileName), ManifestLimit)));
    if (arm.Artifact.RuntimeIdentifier != "osx-arm64" || x64.Artifact.RuntimeIdentifier != "osx-x64")
    {
        throw new InvalidDataException("Expected osx-arm64 and osx-x64 staged bundles.");
    }

    if (arm.Version != x64.Version || arm.Channel != x64.Channel ||
        arm.OldestUpgradable != x64.OldestUpgradable || arm.ReleaseNotesSummary != x64.ReleaseNotesSummary)
    {
        throw new InvalidDataException("Release versions, channels, oldest upgradable versions, and notes must match across architectures.");
    }

    if (arm.Artifact.DashboardAssets is not { } armDash || x64.Artifact.DashboardAssets is not { } x64Dash ||
        !armDash.SequenceEqual(x64Dash))
    {
        throw new InvalidDataException("Both bundles must carry identical dashboard asset manifests.");
    }

    var id = options["key-id"];
    using var key = OpenPrivateKey(options["private-key-pem"]);
    var ring = SigningRing(id, key);
    var publishedAt = TimeProvider.System.GetUtcNow();
    Directory.CreateDirectory(outDir);

    var armZipName = $"switchboard-{arm.Version}-osx-arm64.zip";
    var x64ZipName = $"switchboard-{x64.Version}-osx-x64.zip";
    var armZipPath = Path.Combine(outDir, armZipName);
    var x64ZipPath = Path.Combine(outDir, x64ZipName);
    var armFinal = arm.Document with { PublishedAtUtc = publishedAt, ManifestSequence = sequence };
    var x64Final = x64.Document with { PublishedAtUtc = publishedAt, ManifestSequence = sequence };

    var armZip = SealAndPackBundle(armDir, armFinal, id, key, ring, armZipPath);
    var x64Zip = SealAndPackBundle(x64Dir, x64Final, id, key, ring, x64ZipPath);

    var channelDoc = new ChannelManifestDocument(
        ChannelManifest.CurrentSchemaVersion,
        arm.Version.ToString(),
        arm.Channel,
        arm.OldestUpgradable.ToString(),
        publishedAt,
        sequence,
        publishedAt.AddHours(hours),
        [
            new ChannelArtifactRecord(armZipName, armZip.Size, armZip.Hash, $"{prefix}v{arm.Version}/{armZipName}", armFinal.Artifact),
            new ChannelArtifactRecord(x64ZipName, x64Zip.Size, x64Zip.Hash, $"{prefix}v{x64.Version}/{x64ZipName}", x64Final.Artifact),
        ],
        arm.ReleaseNotesSummary);

    var channelBytes = SerializeChannel(channelDoc);
    var channelSig = SignBytes(channelBytes, id, key);
    var verifiedChannel = Require(ReleaseSignatureVerifier.VerifyChannelManifest(channelBytes, channelSig, ring));
    RequireUnit(verifiedChannel.ValidateFreshness(publishedAt, requiredDownloadUrlPrefix: prefix));

    var channelsDir = Directory.CreateDirectory(Path.Combine(outDir, "channels"));
    var channelBase = Path.Combine(channelsDir.FullName, arm.Channel.ToString().ToLowerInvariant());
    WriteNew(channelBase + ".json", channelBytes);
    WriteNew(channelBase + ".sig", channelSig);

    var checksums = $"{armZip.Hash}  {armZipName}\n{x64Zip.Hash}  {x64ZipName}\n";
    WriteNew(Path.Combine(outDir, "SHA256SUMS.txt"), Encoding.UTF8.GetBytes(checksums));
    Console.WriteLine($"Sealed {arm.Version} ({arm.Channel}, seq {sequence}): {armZipName} ({armZip.Hash}) + {x64ZipName} ({x64Zip.Hash}).");
}

static (long Size, string Hash) SealAndPackBundle(
    string stagedDir,
    BundleManifestDocument document,
    string keyId,
    ECDsa privateKey,
    ReleaseTrustRing ring,
    string outZipPath)
{
    var manifestBytes = SerializeBundle(document);
    var signatureBytes = SignBytes(manifestBytes, keyId, privateKey);
    var verified = Require(ReleaseSignatureVerifier.VerifyBundleManifest(manifestBytes, signatureBytes, ring));

    // Re-verify every binary, engine, and dashboard asset on disk before packing.
    var payloadFiles = new Dictionary<string, (long Size, string Hash)>(StringComparer.Ordinal);
    foreach (var (rel, expectedHash, expectedSize) in ExpectedPayloadFiles(verified.Artifact))
    {
        var full = Path.Combine(stagedDir, rel);
        var d = Digest(full);
        if ((expectedSize.HasValue && d.Size != expectedSize.Value) || d.Hash != expectedHash)
        {
            throw new InvalidDataException($"Staged file mismatch before sealing: {rel}.");
        }

        if (rel.StartsWith("bin/", StringComparison.Ordinal) || rel == "engine/mihomo")
        {
            VerifyMachO(full, verified.Artifact.RuntimeIdentifier, rel);
        }

        payloadFiles[rel] = d;
    }

    // Collect shipped read-only docs (README.md + documents/*.md) and check hygiene.
    var docFiles = new List<string>();
    var readme = Path.Combine(stagedDir, "README.md");
    if (File.Exists(readme))
    {
        CheckDocHygiene(readme);
        docFiles.Add("README.md");
    }

    var docsDir = Path.Combine(stagedDir, "documents");
    if (Directory.Exists(docsDir))
    {
        foreach (var path in Directory.EnumerateFiles(docsDir, "*.md").OrderBy(static p => p, StringComparer.Ordinal))
        {
            CheckDocHygiene(path);
            docFiles.Add("documents/" + Path.GetFileName(path));
        }
    }

    var rootPrefix = $"switchboard-{verified.Version}-{verified.Artifact.RuntimeIdentifier}/";
    var expectedEntries = new Dictionary<string, (long Size, string Hash)>(StringComparer.Ordinal)
    {
        [BundleManifest.FileName] = (manifestBytes.Length, Convert.ToHexStringLower(SHA256.HashData(manifestBytes))),
        [BundleManifest.SignatureFileName] = (signatureBytes.Length, Convert.ToHexStringLower(SHA256.HashData(signatureBytes))),
    };
    foreach (var (rel, d) in payloadFiles)
    {
        expectedEntries[rel] = d;
    }

    foreach (var doc in docFiles)
    {
        expectedEntries[doc] = Digest(Path.Combine(stagedDir, doc));
    }

    Directory.CreateDirectory(Path.GetDirectoryName(outZipPath)!);
    var tempZip = $"{outZipPath}.{Guid.NewGuid():N}.tmp";
    try
    {
        using (var zip = ZipFile.Open(tempZip, ZipArchiveMode.Create))
        {
            foreach (var name in expectedEntries.Keys.OrderBy(static k => k, StringComparer.Ordinal))
            {
                var entry = zip.CreateEntry(rootPrefix + name, CompressionLevel.Optimal);
                entry.LastWriteTime = new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero);
                var executable = name.StartsWith("bin/", StringComparison.Ordinal) || name == "engine/mihomo";
                entry.ExternalAttributes = (executable ? 0x81ED : 0x81A4) << 16;
                using var dest = entry.Open();
                if (name == BundleManifest.FileName)
                {
                    dest.Write(manifestBytes);
                }
                else if (name == BundleManifest.SignatureFileName)
                {
                    dest.Write(signatureBytes);
                }
                else
                {
                    using var src = File.OpenRead(Path.Combine(stagedDir, name));
                    src.CopyTo(dest);
                }
            }
        }

        // Verify every entry in the resulting zip matches exact bytes and digests.
        using (var verifyZip = ZipFile.OpenRead(tempZip))
        {
            var normalized = NormalizeZipEntries(verifyZip);
            if (normalized.Count != expectedEntries.Count)
            {
                throw new InvalidDataException("Unexpected ZIP entry count.");
            }

            foreach (var (rel, expected) in expectedEntries)
            {
                var data = ReadZipEntry(normalized, rel, 256 * 1024 * 1024);
                if (data.Length != expected.Size || Convert.ToHexStringLower(SHA256.HashData(data)) != expected.Hash)
                {
                    throw new InvalidDataException($"ZIP entry verification failed for {rel}.");
                }
            }
        }

        var zipDigest = Digest(tempZip);
        File.Move(tempZip, outZipPath);
        if (Digest(outZipPath) != zipDigest)
        {
            throw new IOException("The output zip changed after verification.");
        }

        return zipDigest;
    }
    finally
    {
        if (File.Exists(tempZip))
        {
            File.Delete(tempZip);
        }
    }
}

static Dictionary<string, ZipArchiveEntry> NormalizeZipEntries(ZipArchive zip)
{
    if (zip.Entries.Count is 0 or > 512)
    {
        throw new InvalidDataException("Release archive entry count is invalid.");
    }

    var files = new List<ZipArchiveEntry>(zip.Entries.Count);
    foreach (var entry in zip.Entries)
    {
        var name = entry.FullName;
        if (string.IsNullOrEmpty(name) || name.StartsWith('/') || name.Contains('\\') ||
            name.Contains("..", StringComparison.Ordinal) || name.Any(char.IsControl))
        {
            throw new InvalidDataException($"Unsafe ZIP entry path: {name}");
        }

        var unixMode = (entry.ExternalAttributes >> 16) & 0xF000;
        if (unixMode == 0xA000)
        {
            throw new InvalidDataException($"Release archive must not contain symbolic links: {name}");
        }

        if (name.EndsWith('/'))
        {
            continue;
        }

        files.Add(entry);
    }

    if (files.Count == 0)
    {
        throw new InvalidDataException("Empty release archive.");
    }

    string? prefix = null;
    var slash = files[0].FullName.IndexOf('/');
    if (slash > 0)
    {
        var candidate = files[0].FullName[..(slash + 1)];
        if (candidate.StartsWith("switchboard-", StringComparison.Ordinal) &&
            candidate[..^1].All(static c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.') &&
            files.All(e => e.FullName.StartsWith(candidate, StringComparison.Ordinal)))
        {
            prefix = candidate;
        }
    }

    var seenIgnoreCase = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    var map = new Dictionary<string, ZipArchiveEntry>(StringComparer.Ordinal);
    foreach (var entry in files)
    {
        var rel = prefix is null ? entry.FullName : entry.FullName[prefix.Length..];
        if (!IsAllowedBundleEntry(rel))
        {
            throw new InvalidDataException($"Unexpected ZIP entry: {rel}");
        }

        if (!seenIgnoreCase.Add(rel) || !map.TryAdd(rel, entry))
        {
            throw new InvalidDataException($"Duplicate ZIP entry: {rel}");
        }
    }

    return map;
}

static bool IsAllowedBundleEntry(string relativePath)
{
    if (string.IsNullOrEmpty(relativePath) ||
        relativePath.StartsWith('/') ||
        relativePath.Contains("..", StringComparison.Ordinal) ||
        relativePath.Contains("//", StringComparison.Ordinal) ||
        relativePath.Contains("/.", StringComparison.Ordinal) ||
        relativePath.Contains('\\') ||
        relativePath.Any(char.IsControl))
    {
        return false;
    }

    if (relativePath is BundleManifest.FileName or BundleManifest.SignatureFileName or "README.md" or
        "bin/switchboard" or "bin/switchboard-daemon" or "bin/switchboard-installer" or
        "bin/switchboard-root" or "engine/mihomo")
    {
        return true;
    }

    if (relativePath.StartsWith("documents/", StringComparison.Ordinal))
    {
        var name = relativePath["documents/".Length..];
        return name.Length > 3 && !name.Contains('/') && name.EndsWith(".md", StringComparison.Ordinal) &&
            name.All(static c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.');
    }

    if (relativePath.StartsWith("dashboard/", StringComparison.Ordinal))
    {
        return relativePath.All(static c => char.IsAsciiLetterOrDigit(c) || c is '/' or '-' or '_' or '.') &&
            Path.GetExtension(relativePath) is ".html" or ".js" or ".mjs" or ".css" or ".svg" or ".png" or
                ".ico" or ".woff2" or ".json" or ".txt";
    }

    return false;
}

static byte[] ReadZipEntry(Dictionary<string, ZipArchiveEntry> entries, string name, int maxBytes)
{
    if (!entries.TryGetValue(name, out var entry))
    {
        throw new InvalidDataException($"Missing ZIP entry: {name}");
    }

    if (entry.Length < 0 || entry.Length > maxBytes)
    {
        throw new InvalidDataException($"ZIP entry exceeds size limit: {name}");
    }

    using var stream = entry.Open();
    var bytes = new byte[entry.Length];
    stream.ReadExactly(bytes);
    if (stream.ReadByte() != -1)
    {
        throw new InvalidDataException($"ZIP entry exceeded declared size: {name}");
    }

    return bytes;
}

static void CopyCheckedDoc(string source, string destination)
{
    CheckDocHygiene(source);
    File.Copy(source, destination);
}

static void CheckDocHygiene(string path)
{
    var text = File.ReadAllText(path);
    if (text.Contains("AGENTS.md", StringComparison.OrdinalIgnoreCase))
    {
        throw new InvalidDataException($"Release document must not refer to repository instructions: {path}");
    }
}

static void VerifyMachO(string path, string rid, string label)
{
    using var stream = File.OpenRead(path);
    Span<byte> header = stackalloc byte[32];
    stream.ReadExactly(header);
    if (stream.Length > 256 * 1024 * 1024 || BinaryPrimitives.ReadUInt32LittleEndian(header) != 0xFEEDFACF ||
        BinaryPrimitives.ReadUInt32LittleEndian(header[4..]) != (rid == "osx-arm64" ? 0x0100000Cu : 0x01000007u) ||
        BinaryPrimitives.ReadUInt32LittleEndian(header[12..]) != 2)
    {
        throw new InvalidDataException($"Expected a {rid} Mach-O executable up to 256 MiB for {label}.");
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
