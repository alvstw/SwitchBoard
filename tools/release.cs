#!/usr/bin/env dotnet
#:project ../src/executables-rootful/SwitchBoard.Installer/SwitchBoard.Installer.csproj
#:project ../src/foundation/SwitchBoard.Transport/SwitchBoard.Transport.csproj
#:property RestorePackagesWithLockFile=false
#:include release/verification.cs
#:include release/files.cs
#:include release/children.cs
#:property AllowUnsafeBlocks=true

// The release tool: a version's whole life, from the name it is given to the tag that closes it.
//
//   dotnet run --file tools/release.cs -- <word> [options]
//
//   status     says what the tree says: the version, the notes, what is kept, the tags, Git. Changes nothing.
//   set        writes the version being worked on into VERSION, the one place it is written.
//   bump       works out the next version from the one that was released, and writes it: the next alpha or
//              beta, the version itself, or the next patch, minor, or major.
//   build      publishes the four programs as a release has them, with its documents, to try by hand. Not a release.
//   bundle     builds the release of that version and verifies it. A check, thrown away. With --keep it builds
//              the version's release from a tag that names none, where it is built elsewhere than it was tagged.
//   adhoc      builds, verifies, and keeps a dev build of the tree as it is, named by its time of building.
//   verify     proves a release by installing it into a sandbox and using it: release/verification.cs.
//   release    releases the version, here: builds the commit once, verifies it, keeps the zip as the version's
//              release, and makes the tag, which names that zip. With --elsewhere it proves and tags only.
//   engine     fetches the engine a release is verified against, held to its SHA-256, where none is installed.
//   publish    on GitHub's runner only: publishes what 'bundle --keep' built there as the release of its tag.
//   record     on a Mac: records the published zip in an annotated published/v<version> tag. Pushes nothing.
//
// A release is one zip that unpacks into a folder of five parts and the documents for a first-time user:
//
//   switchboard-<version>-<runtime>/
//     installer/   switchboard-install      the installer; run from the folder, never installed
//     daemon/      SwitchBoard.Daemon       the API
//     cli/         switchboard              the command that issues access tokens
//     web/         SwitchBoard.WebGateway   serves the dashboard and passes its requests to the daemon
//     dashboard/                            the dashboard: the web page's files
//     *.md, manifest.json
//
// Each of the four programs is published as a single executable that needs no .NET runtime on the Mac. The
// installer and the web gateway are compiled to native code. The daemon and the command, which cannot be, are
// published with the runtime inside their own file and compiled ahead of time, which is called ReadyToRun.
// Neither is trimmed: see the note where they are published.
// The dashboard is built from its locked packages. The manifest lists every file's hash. The documents are
// those in release/documents, filled in with the name of what is built; they are in every build made here.
//
// What it holds to, and says in plain words when it refuses:
//
//   - The version is written once, in VERSION. It is MAJOR.MINOR.PATCH, or that on its way there, with -alpha.N
//     or -beta.N, and nothing else: a name the installer accepts and places in its order of releases, which is
//     asked of the installer's own code. It is not lower in that order than a tag or a kept release, and it is
//     not one that is already tagged or kept.
//   - A version is released in one of two ways, never both. Here: 'release' builds its commit, verifies it,
//     keeps the zip, and tags it, and the tag names the zip and its SHA-256. Or elsewhere: the tag names no
//     release, and 'bundle --keep' builds the release from the tag, on its own commit with no change in the tree.
//     A tag that names a release is never built from again as a kept release: the release is the zip with that SHA-256.
//   - A version names one build for good. Nothing here overwrites a kept release, and no option does.
//   - A release that does not pass verification is not kept, and no option leaves verification out for one that is.
//   - An upgrade is proven from an earlier release itself, from its own zip as it was kept, and from two: the
//     oldest that can be upgraded in place, and the newest below this version. When a zip is not there, that
//     upgrade is not proven: a check says so and goes on, and no version is released. A version that is built
//     elsewhere has its upgrades proven where it is tagged, and its tag says so, in a line for each.
//   - A dev build is not a version's release. Its name says so, <version>-dev.<its time of building>, it is
//     kept apart, and it is never tagged. The installer places it just below the version it is on the way to.
//   - A tag is made only after its commit, copied out of Git and nothing else, has been built as a release and
//     has passed verification. No word here pushes anything.
//   - What is fetched is held to a hash before it is used: the engine, to the one written here. GitHub is
//     spoken to through gh alone, which holds the credentials: nothing here reads, prints, or stores a token.
//   - The files of a GitHub release are built on GitHub's runner and nowhere else. A zip built on a Mac is never
//     uploaded, by any word: of the two ways a version is released, only the one through GitHub puts files there.
//
// Nothing is installed, nothing needs root, and nothing is kept outside local/, which Git ignores, but the
// engine, which is put where 'engine' is told. What is built on the way is in a directory of its own under
// /private/tmp, which is deleted.
//
// It leaves with 0 when the word was done, 1 when a check failed or it refused, and 2 when it was asked wrongly.

using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using SwitchBoard.Installer;
using SwitchBoard.Installer.Hosting;
using SwitchBoard.Installer.Release;

// The short real directory keeps the verification engine's socket within macOS's path limit. The
// test override is accepted only after its real path and ancestry meet the private-directory rule.
try
{
    Environment.SetEnvironmentVariable("TMPDIR", Environment.GetEnvironmentVariable("SWITCHBOARD_RELEASE_TEMP") is { } temporary
        ? ReleaseFiles.TemporaryRoot(temporary) : "/private/tmp");
}
catch (Exception refused) when (refused is InvalidDataException or IOException or UnauthorizedAccessException or ArgumentException)
{
    Console.Error.WriteLine($"SWITCHBOARD_RELEASE_TEMP was refused: {refused.Message}");
    return 1;
}

const string Usage = """
    Usage: dotnet run --file tools/release.cs -- <word> [options]

      status
          What the tree says: the version, the release notes' heading, the releases kept, the tags, Git, the
          release inputs, and the oldest release that can be upgraded. A tag or a publication record that
          cannot be read is said in a line of its own, and the rest still is. Changes nothing.
      set <version>
          Writes VERSION, after checking the name: MAJOR.MINOR.PATCH, or that with -alpha.N or -beta.N; not
          tagged, not kept, and not lower than a tag or a kept release, by the installer's order of releases.
      bump alpha | beta | release
      bump patch | minor | major [--alpha | --beta]
          Works out the next version from the one in VERSION, which has been released, and writes it: the next
          alpha or beta of the same version, the version itself, or the next number, as it is or as its first
          alpha or beta. From 0.3.0-beta.1: beta gives 0.3.0-beta.2, release 0.3.0, minor --alpha 0.4.0-alpha.1.
      build [--output <directory>]
          Publishes the four programs for this Mac as a release has them, with the documents beside them,
          to try by hand, into local/try, which is emptied first. Not a release: no manifest and no zip, and
          the programs and the documents name it <version>-try.
      bundle [--from <zip>] [--engine-binary <file>] [--runtime osx-arm64|osx-x64] [--no-verify]
          Builds the release of the version in VERSION and verifies it, as a check: built under /private/tmp,
          verified, and deleted. --no-verify only builds.
      adhoc [--from <zip>] [--engine-binary <file>]
          Builds, verifies, and keeps a dev build of the tree as it is now, in local/releases/dev, named
          <version>-dev.<its time of building, in UTC>. The installer places it just below that version.
      verify <zip> [--from <earlier zip>] [--engine-binary <file>]
          Proves a release by installing it into a sandbox and using it.
      record <zip>
          On a Mac: records a published zip in published/v<version>, bound to the version's tag and commit.
          Ask GitHub for its digest first: whoever runs this vouches for the zip being the published one.
          This word asks GitHub nothing and pushes nothing. Pushing the tag is the owner's to do.

    A version is released in one of two ways, and never both:

      release [--engine-binary <file>]
          Here, in one word. The tree is the commit; the version is neither tagged nor kept; its notes begin
          with it. The commit, copied out of Git, is built as a release once and verified, each upgrade
          proven. Then the zip is kept in local/releases as the version's release, and the tag is made,
          which names that zip and its SHA-256. Nothing of it goes to GitHub: a zip built here is never
          uploaded.
      release --elsewhere [--engine-binary <file>]
          The other way: the commit is proven here in the same way, upgrades and all, and tagged, and nothing
          is kept. The tag names no release, and says in a line for each that the upgrade was proven here.
          The version's release is then built from the tag, with:
      bundle --keep [--engine-binary <file>] [--runtime osx-arm64|osx-x64]
          Builds the version's release from its tag and keeps it in local/releases: on the tag's own commit,
          with no change in the tree. Refused for a tag that names a release. An upgrade is proven where the
          earlier release's zip is kept; where it is not, the tag has to say it was proven where it was
          tagged, and the release is built and verified without it.
      publish
          On GitHub's runner only, in the Release workflow: publishes the zip that bundle --keep built there
          as the GitHub release of its tag, with its SHA-256 and its notes. Refused anywhere else, and for a
          version that was released here. SWITCHBOARD_RELEASE_SHA256 must hold this run's build-job hash:
          sixty-four lower-case hexadecimal digits, in the publishing step's own environment.
          After the public release reads back, records its zip and hash in published/v<version> and reads
          that tag back. Run the Publish job again to finish a missing record of these same public files.

    What is proven where. Here, before a tag is made: the commit builds, passes verification, and upgrades
    from the oldest release that can be upgraded in place and from the newest below this version, each from
    its own zip. On GitHub: what was built there passes verification, without an upgrade. What nobody proves:
    that the files GitHub built upgrade from an earlier release.

      engine --into <directory>
          Fetches the engine a release is verified against, where none is installed, as <directory>/mihomo,
          held to the SHA-256 written in this tool. Prints the file's path and nothing else.

    None of these pushes anything. --from names one earlier zip for bundle as a check, adhoc, or verify, by
    its release's own file name, which says which release it is: nothing of it is read before its hash is held.
    release, release --elsewhere, and bundle --keep find both kept zips themselves: the oldest release that
    can be upgraded in place, and the newest release below this one. They refuse --from.
    --engine-binary names the engine a release is verified against; without it, the mihomo on the path.
    """;

// Where the repository is: two directories above this file, which .NET names to a file-based program it starts.
// The path the compiler writes into a program for its own source is not asked: where CI is set, as on a build
// runner, the build maps source paths, and that one reads "/_/tools/release.cs".
if (AppContext.GetData("EntryPointFilePath") is not string startedFrom || !File.Exists(startedFrom)
    || Path.GetDirectoryName(Path.GetDirectoryName(Path.GetFullPath(startedFrom))) is not { } repository
    || !File.Exists(Path.Combine(repository, "SwitchBoard.slnx")))
{
    Console.Error.WriteLine("This tool cannot tell where the repository is: .NET did not name the file it was started from, or that file is not in the repository's tools directory. Run it as: dotnet run --file tools/release.cs -- <word>");
    return 1;
}

var versionFile = Path.Combine(repository, "VERSION");
var notesFile = Path.Combine(DocumentsOf(repository), "RELEASE-NOTES.md");

// The private notes: every release there has been, alphas and betas too, for whoever makes them. They are beside
// what a release carries, and are in no release: only release/documents is copied into one.
var privateNotesFile = Path.Combine(repository, "release", "RELEASE-NOTES-PRIVATE.md");

// SECURITY INVARIANT: the engine a release is verified against, where none is installed, is this one and no
// other: mihomo's own release for Apple silicon, fetched from this address over HTTPS and held to this SHA-256
// of the file as it is published, before a byte of it is unpacked or written. Changing the engine means
// changing all of these together, after comparing the hash with the one its publisher gives. There is no
// hash here for an Intel Mac, so none is fetched for one.
const string EngineVersion = "v1.19.31";
const string EngineAddress = "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.31/mihomo-darwin-arm64-v1.19.31.gz";
const string EngineSha256 = "d131f44b3deb2a8356f7ac75048ad67a10d53243323951c4f3cda7b672922963";

// The one release whose tag predates release hashes. It is a released build, never permission to rebuild.
const string HistoricalRelease = "0.3.0-beta.1";
const string HistoricalReleaseSha256 = "ddf4752dbd7f2b554977e6d41c5f10c028bf183584abb1c08847d276c2f33e5d";

// The most that is read of it, and the most it may unpack to: several times what it is, and no more.
const int EngineMostFetched = 64 * 1024 * 1024;
const int EngineMostUnpacked = 256 * 1024 * 1024;

// Releases are kept in the private, Git-ignored store beside the records that describe them, and dev builds
// apart from the versions' own.
var kept = Path.Combine(repository, "local", "releases");
var keptDev = Path.Combine(kept, "dev");
var thisMac = RuntimeInformation.RuntimeIdentifier;

// Git is asked only where this directory is itself a working tree, so that no repository above it is ever
// taken for this one.
var isGit = Directory.Exists(Path.Combine(repository, ".git")) || File.Exists(Path.Combine(repository, ".git"));

if (args.Length == 0)
{
    return Misuse("Name what to do.");
}

if (args[0] is "--help" or "-h" or "help")
{
    Console.WriteLine(Usage);
    return 0;
}

try
{
    return args[0] switch
    {
        "status" => Taking(null, [], []) is { } ? Status() : 2,
        "set" => Taking("the version", [], []) is { } asked ? Set(asked.Thing!) : 2,
        "bump" => Taking("what to bump: alpha, beta, release, patch, minor, or major", ["--alpha", "--beta"], []) is { } asked ? Bump(asked) : 2,
        "build" => Taking(null, [], ["--output"]) is { } asked ? Build(asked.Value("--output")) : 2,
        "bundle" => Taking(null, ["--keep", "--no-verify"], ["--from", "--engine-binary", "--runtime"]) is { } asked ? await Bundle(asked) : 2,
        "adhoc" => Taking(null, [], ["--from", "--engine-binary"]) is { } asked ? await Adhoc(asked) : 2,
        "verify" => Taking("the release zip to verify", [], ["--from", "--engine-binary"]) is { } asked ? await Verify(asked) : 2,
        "release" => Taking(null, ["--elsewhere"], ["--from", "--engine-binary"]) is { } asked ? await Release(asked) : 2,
        "engine" => Taking(null, [], ["--into"]) is { } asked ? await FetchEngine(asked.Value("--into")) : 2,
        "publish" => Taking(null, [], []) is { } ? Publish() : 2,
        "record" => Taking("the published release zip", [], []) is { } asked ? Record(asked.Thing!) : 2,
        _ => Misuse($"'{args[0]}' is not a word this tool has."),
    };
}
catch (Exception failed) when (failed is GitQuestionFailed or TimeoutException)
{
    return Refuse(failed.Message);
}

// ---- status ---------------------------------------------------------------------------------------------------

// Says what the tree says, and changes nothing: it reads files, and asks Git without letting it write.
int Status()
{
    var (version, problem) = Recorded();
    Say("Version", version ?? $"not readable: {problem}");

    var heading = NotesHeading();
    Say("Release notes", heading switch
    {
        null => "release/documents/RELEASE-NOTES.md has no heading for a release",
        "## @VERSION@" => $"{heading}, which a release fills in with its own name",
        _ when version is not null && heading == $"## {version}" => $"{heading}, written out",
        _ => $"{heading}: not this version's, so a release of this version would not pass verification",
    });

    if (version is not null)
    {
        Say("Notes for it", NotesNotReady(version) ?? "the public notes begin with it, and hold versions only below that; the private notes have its section");
    }

    var (releases, devs) = (KeptIn(kept), KeptIn(keptDev));
    // What is kept here under a version's name: a version's release, which 'release' kept as it tagged it or
    // 'bundle --keep' built from its tag, and an earlier release, to prove an upgrade from.
    Say("Kept here", releases.Count == 0 ? "no version's release, in local/releases" : string.Join('\n', releases.Select(release => Path.GetFileName(release.File))));
    Say("Dev builds", devs.Count == 0 ? "none in local/releases/dev" : string.Join('\n', devs.Select(release => Path.GetFileName(release.File))));

    var tags = Tags();
    Say("Tags", tags is null ? "not a Git repository" : tags.Count == 0 ? "none named v*" : string.Join(' ', tags));

    // What each version tag says, where it reads. This word is a report, and the Release workflow runs it before
    // it builds: a tag that cannot be read, or one whose publication record cannot be, is said in a line of its
    // own, in the reader's words, and the rest is still read and said. Unread is never taken for absent: the
    // line says so. The words that act read the tags they use themselves, and refuse one that cannot be read.
    var said = new Dictionary<string, TagAnnotation>(StringComparer.Ordinal);
    foreach (var tag in tags ?? [])
    {
        string pinned;
        try
        {
            pinned = TagObject(tag);
            said[tag] = AnnotationAt(pinned, tag);
        }
        catch (GitQuestionFailed unread)
        {
            Say("Tag not read", $"{tag}: {unread.Why}");
            continue;
        }

        PublicationRecord? publication = null;
        string? notRead = null;
        try
        {
            publication = PublicationOf(tag[1..], pinned, said[tag]);
        }
        catch (GitQuestionFailed unread)
        {
            notRead = unread.Why;
        }

        if (notRead is null && said[tag].Kind != TagKind.Elsewhere) continue;
        Say("Publication", notRead is not null ? $"{tag}: NOT READ. {notRead}"
            : publication is null ? $"{tag}: publication is not recorded here; fetch the tags; if GitHub has none, 'record' makes it from the published zip"
            : $"{publication.Tag}: {publication.File}, SHA-256 {publication.Sha256}");
        foreach (var release in releases.Where(release => release.Version == tag[1..]))
        {
            Say("Kept publication", $"{Path.GetFileName(release.File)}, " + (notRead is not null ? "whose publication record cannot be read"
                : publication is null ? "which has no publication record here"
                : Path.GetFileName(release.File) == publication.File && Sha256Of(release.File) == publication.Sha256
                    ? "which is the recorded one" : "which is NOT the recorded one"));
        }
    }
    if (version is not null)
    {
        var ofIt = releases.Where(release => release.Version == version).ToList();
        var here = tags is null ? null : GitRead("rev-parse", "--verify", "-q", "HEAD").Trim();
        var tagged = tags?.Contains("v" + version) == true;
        var onCommit = tagged && Git("rev-parse", "--verify", "-q", $"refs/tags/v{version}^{{commit}}") is { ExitCode: 0 } points ? points.Output.Trim() : null;

        // What this version's tag says, as it was read above, or nothing when it is tagged and its tag was not read.
        var says = said.GetValueOrDefault("v" + version);
        var named = says?.Sha256;
        Say("This version", string.Join('\n',
            tags is null ? "tags cannot be told: not a Git repository"
                : !tagged ? "not tagged. 'release' builds, verifies, keeps, and tags it here; 'release --elsewhere' proves and tags it, to be built elsewhere"
                : onCommit is null ? $"tagged, as v{version}, on a commit that Git could not name"
                : $"tagged, as v{version}, on {(onCommit == here ? "this commit" : $"commit {onCommit}, which is not this one")}",
            tags is null ? "so whether it is released cannot be told"
                : !tagged ? "so it is not released"
                : says is null ? "what its tag says is not read, so whether it is released cannot be told"
                : named is not null ? $"released where it was tagged: its release is the zip with SHA-256 {named}"
                : says.Upgrades is { Count: > 0 } proven ? "tagged without a release: 'bundle --keep' builds its release from the tag, elsewhere or here\n" + string.Join('\n', proven)
                : "tagged without a release: 'bundle --keep' builds its release from the tag, elsewhere or here",
            ofIt.Count == 0 ? "no release of it is kept here"
                : string.Join('\n', ofIt.Select(release => $"kept here: {Path.GetFileName(release.File)}, "
                    + (!tagged ? "though it has no tag: what an interrupted release leaves, to remove by hand"
                        : says is null ? "and whether it is its tag's release cannot be told"
                        : named is null ? "its publication is reported above"
                        : Sha256Of(release.File) == named ? "which is the one its tag names" : "which is NOT the one its tag names")))));
    }

    if (!isGit)
    {
        Say("Git", "not a Git repository");
    }
    else
    {
        var branch = Git("symbolic-ref", "--short", "-q", "HEAD");
        var commit = Git("rev-parse", "--verify", "-q", "HEAD");
        var changes = GitRead("status", "--porcelain").Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Say("Git", string.Join('\n',
            $"branch {(branch.ExitCode == 0 ? branch.Output.Trim() : "could not be read: HEAD may not be on one")}",
            $"commit {(commit.ExitCode == 0 ? commit.Output.Trim() : "could not be read")}",
            changes.Length == 0 ? "no uncommitted changes" : $"uncommitted changes, in {changes.Length} path(s)"));
    }

    var projects = Programs(repository).Select(program => program.Project).ToList();
    if (projects.Any(project => !File.Exists(Path.Combine(repository, project, "obj", "project.assets.json"))))
    {
        Say("Release inputs", "cannot be told: nothing has been restored here. 'dotnet restore SwitchBoard.slnx' restores, and this then reads it");
    }
    else
    {
        var fetched = FetchedInputs(repository, projects);
        var unpinned = UnpinnedInputs(repository, projects);
        var gone = RecordedInputs(repository).Keys.Except(fetched.Select(input => input.Key), StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        Say("Release inputs", unpinned.Count == 0 && gone.Count == 0
            ? $"current: tools/release-inputs.json records the {fetched.Count} packs the last restore fetched, each with its hash"
            : string.Join('\n', new[] { "NOT current, by the last restore:" }.Concat(unpinned).Concat(gone.Select(key => $"{key} is recorded and no longer fetched."))));
    }

    var oldest = releases.Where(release => release.Version == Layout.OldestUpgradable).Select(release => Path.GetFileName(release.File)).ToList();
    Say("Oldest upgradable", $"{Layout.OldestUpgradable}; " + (oldest.Count == 0
        ? "its zip is NOT kept, so an upgrade from it cannot be proven here"
        : $"its zip is kept, to prove an upgrade from: {string.Join(", ", oldest)}"));
    return 0;
}

// ---- set, and bump --------------------------------------------------------------------------------------------

// Writes the version being worked on, after checking it: against the installer's own rules for a name, against
// what is tagged, and against what is kept.
int Set(string version)
{
    if (CannotBeTheVersion(version) is { } why)
    {
        return Refuse(why);
    }

    return Write(version);
}

// Works out the next version from the one in VERSION, which has been released, and writes it. A version is
// MAJOR.MINOR.PATCH, and on its way there it is -alpha.N and then -beta.N: 'alpha' and 'beta' give the next of
// those, 'release' the version itself, and 'patch', 'minor', and 'major' the next number, as it is or, with
// --alpha or --beta, as the first of that stage.
int Bump(Asked asked)
{
    var (what, alpha, beta) = (asked.Thing!, asked.Has("--alpha"), asked.Has("--beta"));
    if (what is not ("alpha" or "beta" or "release" or "patch" or "minor" or "major"))
    {
        return Misuse($"'{what}' is not something to bump. It is one of: alpha, beta, release, patch, minor, major.");
    }

    if (alpha && beta)
    {
        return Misuse("--alpha and --beta do not go together: the next version starts as one or the other.");
    }

    if ((alpha || beta) && what is not ("patch" or "minor" or "major"))
    {
        return Misuse($"--alpha and --beta go with patch, minor, and major, which name a new number, and not with '{what}'.");
    }

    if (Recorded() is not { Version: { } version } || ReleaseOrder.Place(version) is not { } place)
    {
        return Refuse($"There is no version to bump: {Recorded().Problem}");
    }

    // A version that is neither tagged nor kept is still the one being worked on: there is nothing after it yet.
    if (Tags()?.Contains("v" + version) != true && KeptIn(kept).All(release => release.Version != version))
    {
        return Refuse($"Version {version} is neither tagged nor kept, so it is still the version being worked on, and there is no next one yet. To name another version outright, use 'set <version>'.");
    }

    var (number, stage, n) = (place.Number, place.Stage, place.StageNumber);
    var its = $"{number.Major}.{number.Minor}.{number.Build}";
    var starting = alpha ? "-alpha.1" : beta ? "-beta.1" : string.Empty;
    var (next, refused) = what switch
    {
        "alpha" when stage == ReleaseStage.Alpha => ($"{its}-alpha.{n + 1}", null),
        "alpha" when stage == ReleaseStage.Beta => (null, $"Version {version} is a beta, and alpha comes before beta: there is no alpha after it. The next beta is 'bump beta'."),
        "alpha" => ((string?)null, $"Version {version} is a version itself, so say which version the alpha is of: 'bump minor --alpha', or patch or major."),
        "beta" when stage == ReleaseStage.Alpha => ($"{its}-beta.1", null),
        "beta" when stage == ReleaseStage.Beta => ($"{its}-beta.{n + 1}", null),
        "beta" => (null, $"Version {version} is a version itself, so say which version the beta is of: 'bump minor --beta', or patch or major."),
        "release" when stage == ReleaseStage.Version => (null, $"Version {version} is a version itself already: it has no alpha or beta to leave behind."),
        "release" => (its, null),
        "patch" => ($"{number.Major}.{number.Minor}.{number.Build + 1}{starting}", null),
        "minor" => ($"{number.Major}.{number.Minor + 1}.0{starting}", null),
        _ => ($"{number.Major + 1}.0.0{starting}", (string?)null),
    };
    if (next is null)
    {
        return Refuse(refused!);
    }

    if (CannotBeTheVersion(next) is { } why)
    {
        return Refuse($"'bump {what}' from {version} gives {next}. {why}");
    }

    return Write(next);
}

// Why a name cannot be the version being worked on, or nothing when it can: the installer's rules for a name,
// then what is tagged and what is kept, by the installer's own order of releases.
string? CannotBeTheVersion(string version)
{
    if (NotAVersion(version) is { } why)
    {
        return $"'{version}' cannot be the version. {why}";
    }

    var tags = Tags();
    var (releases, devs) = (KeptIn(kept), KeptIn(keptDev));

    // A version names one build for good: one that is tagged or kept has been named already.
    if (tags?.Contains("v" + version) == true)
    {
        return $"Version {version} is already tagged, as v{version}. A version names one build for good: what comes next is a new version.";
    }

    if (releases.FirstOrDefault(release => release.Version == version) is { } already)
    {
        return $"Version {version} is already kept, as local/releases/{Path.GetFileName(already.File)}. A version names one build for good: what comes next is a new version.";
    }

    // An installation only moves forward, so a version below one that exists could not be installed over it.
    var place = ReleaseOrder.Place(version)!.Value;
    var placed = (tags ?? []).Select(tag => (What: $"the tag {tag}", Place: ReleaseOrder.Place(tag[1..])))
        .Concat(releases.Select(release => (What: $"the kept release {release.Version}", Place: ReleaseOrder.Place(release.Version))))
        .Concat(devs.Select(release => (What: $"the kept dev build {release.Version}", Place: ReleaseOrder.Place(release.Version))))
        .Where(existing => existing.Place is not null)
        .OrderByDescending(existing => existing.Place!.Value)
        .ToList();
    return placed.Count > 0 && place.CompareTo(placed[0].Place!.Value) < 0
        ? $"Version {version} is lower than {placed[0].What}. An installation does not go backwards, so the version does not either."
        : null;
}

// Writes the version into VERSION, reads it back, and says what it was and what it is.
int Write(string version)
{
    var was = Recorded().Version;
    File.WriteAllText(versionFile, version + "\n");
    if (Recorded().Version != version)
    {
        return Refuse($"VERSION was written and does not read back as {version}.");
    }

    Say("Version", was is null || was == version ? version : $"{version}, where it was {was}");
    Say("Written to", versionFile);
    if (!isGit)
    {
        Say("Checked against", "the releases kept in local/releases. This is not a Git repository, so no tag was looked at");
    }

    return 0;
}

// ---- build ----------------------------------------------------------------------------------------------------

// Publishes the four programs exactly as a release publishes them, for this Mac, into a directory to try them
// from by hand, with the documents a release carries beside them, so that what is tried is read with what it
// will ship with. It is not a release: there is no dashboard, no manifest, and no zip, and each program and
// each document names the build <version>-try, so that nothing made here can be taken for the version.
int Build(string? output)
{
    if (Recorded() is not { Version: { } version })
    {
        return Refuse($"There is no version to build: {Recorded().Problem}");
    }

    if (thisMac is not ("osx-arm64" or "osx-x64"))
    {
        return Refuse($"'{thisMac}' is not a kind of Mac this can be built for.");
    }

    // The directory is emptied first, so that nothing from an earlier build is tried in place of this one. The
    // default is this tool's own. A directory that was named is emptied only when it holds nothing but what
    // this word puts there, the four parts and the documents: what is in any other is not this tool's to delete.
    string[] parts = ["installer", "daemon", "cli", "web"];
    var target = Path.GetFullPath(output ?? Path.Combine(repository, "local", "try"));
    if (File.Exists(target))
    {
        return Refuse($"{target} is a file. Name a directory for the programs.");
    }

    if (Directory.Exists(target))
    {
        var its = parts.Concat(Directory.EnumerateFiles(DocumentsOf(repository), "*.md").Select(document => Path.GetFileName(document))).Append(".DS_Store").ToList();
        var others = Directory.GetFileSystemEntries(target).Select(entry => Path.GetFileName(entry)).Where(entry => !its.Contains(entry)).Order(StringComparer.Ordinal).ToList();
        if (output is not null && others.Count > 0)
        {
            return Refuse($"{target} holds what this did not put there: {string.Join(", ", others.Take(5))}{(others.Count > 5 ? ", and more" : string.Empty)}. "
                + "The output is emptied first, and only a directory of this word's own is: name an empty one, or one that does not exist.");
        }

        Directory.Delete(target, recursive: true);
    }

    Directory.CreateDirectory(target);

    var named = version + "-try";
    var name = $"switchboard-{named}-{thisMac}";
    if (!PublishPrograms(repository, target, thisMac, named))
    {
        return 1;
    }

    RemoveWhatIsNotInstalled(target);
    if (!WriteDocuments(repository, target, named, name))
    {
        return 1;
    }

    // Read back, from what was made. The installer says its name and does nothing else. Of the documents, two
    // of the things a release's verification holds its documents to are held here too: nothing is left to fill
    // in, and the release notes begin with this build. The rest of that verification is for a release.
    var said = Capture(target, Path.Combine(target, Layout.InstallerProgram), "--version").Output.Trim();
    var documents = Directory.GetFiles(target, "*.md").Order(StringComparer.Ordinal).ToList();
    var heading = File.ReadLines(Path.Combine(target, "RELEASE-NOTES.md")).FirstOrDefault(line => line.StartsWith("## ", StringComparison.Ordinal));
    var unfilled = documents.Where(document => Regex.IsMatch(File.ReadAllText(document), "@[A-Z_]+@")).Select(document => Path.GetFileName(document)).ToList();
    (string Claim, bool Holds, string? Detail)[] checks =
    [
        ($"the installer names itself {named}", said == named, said),
        ("the documents are beside the programs, and have nothing left to fill in", documents.Count > 0 && unfilled.Count == 0, string.Join(", ", unfilled)),
        ("the release notes begin with this build", heading == $"## {named}", heading),
    ];

    Console.WriteLine();
    Console.WriteLine("What was built, read back:");
    foreach (var (claim, holds, detail) in checks)
    {
        Console.WriteLine($"  {(holds ? "ok     " : "FAILED ")} {claim}");
        if (!holds && !string.IsNullOrWhiteSpace(detail))
        {
            Console.WriteLine($"          {detail}");
        }
    }

    Console.WriteLine();
    Say("Programs", string.Join('\n', new[] { Layout.InstallerProgram, Layout.DaemonProgram, Layout.CliProgram, Layout.WebProgram }.Select(program => Path.Combine(target, program))));
    Say("Documents", $"{documents.Count}, in {target}: {string.Join(", ", documents.Select(document => Path.GetFileName(document)))}");
    Say("Named", named);
    Say("For", thisMac);
    Console.WriteLine("Not a release: no dashboard, no manifest, no zip. It is to try by hand, and is not handed over. The documents");
    Console.WriteLine($"are a release's, filled in with this build's name: the zip and the folder they speak of, {name}, are not made.");
    return checks.All(check => check.Holds) ? 0 : 1;
}

// ---- bundle ---------------------------------------------------------------------------------------------------

// Builds the release of the version in VERSION and verifies it. Without --keep that is a check, and what was
// built is deleted. With --keep the zip is kept in local/releases, which is what makes it the version's release.
async Task<int> Bundle(Asked asked)
{
    var (keep, verify) = (asked.Has("--keep"), !asked.Has("--no-verify"));
    if (keep && asked.Value("--from") is not null)
    {
        return Misuse("'bundle --keep' finds both earlier releases' kept zips itself: the oldest that can be upgraded in place and the newest below this version. --from is for 'bundle' as a check, 'adhoc', and 'verify'.");
    }
    if (keep && !verify)
    {
        return Misuse("A release that is kept has passed verification. --no-verify is for a check, and does not go with --keep.");
    }

    if (!verify && (asked.Value("--from") ?? asked.Value("--engine-binary")) is not null)
    {
        return Misuse("--from and --engine-binary are for the verification, which --no-verify leaves out.");
    }

    var runtime = asked.Value("--runtime") ?? thisMac;
    if (runtime is not ("osx-arm64" or "osx-x64"))
    {
        return Misuse($"'{runtime}' is not a kind of Mac this can be built for. Use osx-arm64 or osx-x64.");
    }

    if (Recorded() is not { Version: { } version })
    {
        return Refuse($"There is no version to build: {Recorded().Problem}");
    }

    var name = $"switchboard-{version}-{runtime}";
    string? taggedCommit = null;
    if (keep)
    {
        // This is the second of the two ways a version is released: it was tagged without a release, and its
        // release is built from that tag and from nothing else. The tag is there, it names no release, it is
        // on the commit that is checked out, and the tree is that commit.
        const string otherwise = "'release' releases a version here, tag and all; 'bundle' without --keep checks one; 'adhoc' keeps a dev build to try.";
        if (!isGit)
        {
            return Refuse($"This is not a Git repository, and a version's release is built from the version's tag. {otherwise}");
        }

        var (head, tagged) = (Git("rev-parse", "--verify", "-q", "HEAD"), Git("rev-parse", "--verify", "-q", $"refs/tags/v{version}^{{commit}}"));
        if (head.ExitCode != 0 || tagged.ExitCode != 0)
        {
            return Refuse($"Git could not read HEAD or the commit of tag v{version}, so the commit to build is not known. 'bundle --keep' builds from its tag and nothing else. {otherwise}");
        }

        // SECURITY INVARIANT: a version is built once. Whether it has been is read from its tag, so a tag whose
        // words cannot be read, one that is not annotated, is not built from: a checkout that fetched a tag as
        // a bare name would otherwise make every version look as if it had no release.
        if (!IsAnnotated("v" + version))
        {
            return Refuse($"The tag v{version} here is not an annotated tag, so what it says cannot be read, and whether version {version} has its release cannot be told. A version's tag is annotated: 'release' makes it so. If this checkout fetched the tag as a bare name, fetch the tag itself.");
        }

        // A tag that names a release was made by 'release', which kept that release as it made the tag. The
        // version has its one build, and it is that zip, wherever it is now.
        if (AnnotationOf("v" + version).Sha256 is { } released)
        {
            return Refuse($"The tag v{version} names its release: SHA-256 {released}. Version {version} was released where it was tagged, and nothing builds it again as a kept release: a version names one build for good. The zip to hold is the one with that SHA-256.");
        }

        if (tagged.Output.Trim() != head.Output.Trim())
        {
            return Refuse($"The tag v{version} is on commit {tagged.Output.Trim()}, and what is checked out is commit {head.Output.Trim()}. A version's release is built from its tag's commit and no other.");
        }

        var changes = GitRead("status", "--porcelain").Split('\n', StringSplitOptions.RemoveEmptyEntries);
        if (changes.Length > 0)
        {
            return Refuse($"The tree has changes, in {changes.Length} path(s), so it is not what the tag v{version} names:\n  "
                + string.Join("\n  ", changes.Take(10)) + (changes.Length > 10 ? "\n  and more" : string.Empty)
                + "\nA version's release is built from its tag's commit, with nothing changed.");
        }

        // A version names one build for good. There is no option that builds over a kept release: replacing
        // one is the owner's own act, done by hand.
        if (KeptIn(kept).FirstOrDefault(release => release.Version == version && release.Runtime == runtime) is { } already)
        {
            return Refuse($"{name} is already kept, as {already.File}. A version names one build for good, and nothing here builds over one: a fix is a new version.");
        }

        if (NotesNotReady(version) is { } notReady)
        {
            return Refuse(notReady);
        }

        taggedCommit = tagged.Output.Trim();
    }

    string? engine = null;
    List<Upgrade> upgrades = [new Upgrade("none", null, "not tried: --no-verify was given")];
    if (verify)
    {
        if ((engine = Engine(asked.Value("--engine-binary"))) is null || UpgradesFrom(asked.Value("--from"), version, runtime) is not { } from)
        {
            return 2;
        }

        upgrades = from;

        // What is kept under a version's name has had each of its upgrades proven. Here, from the earlier
        // release's own zip, where that is kept. Where it is not, as on a build runner, the tag has to say that
        // the upgrade was proven where the tag was made, in the line 'release --elsewhere' writes when it has
        // proven it: then this builds and verifies without that upgrade, and says where it was proven.
        for (var index = 0; keep && index < upgrades.Count; index++)
        {
            if (upgrades[index].Zip is not null)
            {
                continue;
            }

            if (UpgradeProvenAtTheTag("v" + version, upgrades[index].From, runtime) is not { } line)
            {
                return Refuse($"The upgrade: {upgrades[index].Said}. And the tag v{version} does not say that it was proven where the tag was made, as a tag made by 'release --elsewhere' does. A version's release is not kept without that upgrade proven, here or there.");
            }

            upgrades[index] = upgrades[index] with { Said = $"not tried here, where the zip of release {upgrades[index].From} is not kept. The tag says: {line}" };
        }

        Announce(upgrades);
    }

    Built? built;
    string? release = null;
    var work = Scratch();
    try
    {
        var source = keep ? CopyCommit(taggedCommit!, work) : repository;
        if (source is null)
        {
            return 1;
        }

        if (verify)
        {
            if (SnapshotUpgrades(upgrades, work) is not { } snapshots)
            {
                return 1;
            }

            upgrades = snapshots;
        }

        if ((built = BuildRelease(source, version, runtime, Directory.CreateDirectory(Path.Combine(work, "built")).FullName)) is null)
        {
            return 1;
        }

        if (!verify)
        {
            Console.WriteLine("NOT VERIFIED: --no-verify was given. This was built and not used, and it is not kept.");
        }
        else
        {
            Console.WriteLine("Verifying the release...");
            if (await Verification.RunAsync(new ReleaseZip(built.Zip, built.Sha256), engine!, ZipsOf(upgrades)) != 0)
            {
                return Refuse(keep ? "The release did not pass verification and was not kept." : "The release did not pass verification.");
            }
        }

        // SECURITY INVARIANT: a release is kept only if it has been seen to work: unzipped, installed into a sandbox
        // by its own installer, every program in it started and exercised against a real engine on test ports.
        if (keep && (release = Keep(built.Zip, kept, built.Sha256)) is null)
        {
            return 1;
        }
    }
    finally
    {
        Directory.Delete(work, recursive: true);
    }

    Console.WriteLine();
    Say("Version", version);
    Say("For", runtime);
    Say("Holds", $"{built.Manifest.Files.Count} files: the five parts and the documents");
    Say("Manifest", $"SHA-256 {ReleaseManifest.Hash(built.Manifest.ToJson())}");
    Say("Upgrade", SaidOf(upgrades));
    if (release is not null)
    {
        Say("Zip", release);
        Say("Size", $"{new FileInfo(release).Length / 1024.0 / 1024.0:F1} MB");
        Say("SHA-256", built.Sha256);
        Console.WriteLine($"Kept. This is version {version}'s release, built from its tag v{version}, on commit {taggedCommit}.");
        if (Environment.GetEnvironmentVariable("GITHUB_OUTPUT") is { Length: > 0 } output)
        {
            File.AppendAllText(output, $"sha256={built.Sha256}\n");
        }
    }
    else if (Directory.Exists(work))
    {
        return Refuse($"A check, and what was built could not be deleted: {work}");
    }
    else
    {
        Console.WriteLine($"A check: it was built in {work}, {(verify ? "verified" : "not verified")}, and deleted. Nothing was kept.");
        if (verify)
        {
            Console.WriteLine("To release the version, once the owner has said so and the change is committed: dotnet run --file tools/release.cs -- release");
        }
    }

    return 0;
}

// ---- adhoc ----------------------------------------------------------------------------------------------------

// A dev build, in one word: a real, installable release of the tree as it is now, built, verified, and kept
// apart. It is not the version's release. Its name is the whole of the version it is on the way to, stage
// included, then "-dev." and the time it was built, in UTC and to the second, so it can be told from every
// other and from the version's own, and so it is the one thing a release holds that is a date: a dev build
// cannot be built again the same, and is never tagged.
async Task<int> Adhoc(Asked asked)
{
    if (Recorded() is not { Version: { } version })
    {
        return Refuse($"There is no version to make a dev build of: {Recorded().Problem}");
    }

    if (thisMac is not ("osx-arm64" or "osx-x64"))
    {
        return Refuse($"'{thisMac}' is not a kind of Mac this can be built for.");
    }

    // A dev build is on the way to its version. Once that version has a release, what the tree builds comes
    // after it, and would be named as if it came before.
    if (KeptIn(kept).FirstOrDefault(release => release.Version == version) is { } released)
    {
        return Refuse($"Version {version} already has its release, kept as {Path.GetFileName(released.File)}. What the tree is now is on the way to the next version: name that first, with 'bump' or 'set <version>'.");
    }

    if (Tags()?.Contains("v" + version) == true)
    {
        return Refuse($"Version {version} is tagged, as v{version}. What the tree is now is on the way to the next version: name that first, with 'bump' or 'set <version>'.");
    }

    var dev = $"{version}-dev.{DateTimeOffset.UtcNow.ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture)}";
    var name = $"switchboard-{dev}-{thisMac}";

    // The installer goes by the name alone, so its own rules are asked before anything is built: it has to accept
    // the name, and to place it where a dev build belongs. That is over the oldest release that can be upgraded,
    // over an earlier dev build of the same version, and beneath the version's own release, which has to be
    // installable over it.
    var another = KeptIn(keptDev).LastOrDefault(release => release.Version.StartsWith(version + "-dev.", StringComparison.Ordinal))?.Version ?? $"{version}-dev.20000101T000000Z";
    var unfit = new[]
    {
        ReleaseManifest.IsSafeVersion(dev) ? null : $"it would not accept '{dev}' as a release's name.",
        ReleaseOrder.Refusal(Layout.OldestUpgradable, dev) is { } overOldest ? $"over release {Layout.OldestUpgradable}, the oldest that can be upgraded: {overOldest}" : null,
        ReleaseOrder.Refusal(another, dev) is { } overAnother ? $"over the dev build {another}: {overAnother}" : null,
        ReleaseOrder.Refusal(dev, version) is { } beneathItsVersion ? $"and version {version}'s own release over it: {beneathItsVersion}" : null,
    }.OfType<string>().ToList();
    if (unfit.Count > 0)
    {
        return Refuse($"The installer would not take {dev} as a dev build of version {version}:\n  {string.Join("\n  ", unfit)}\nNothing was built.");
    }

    // Its name is its time of building, to the second, and two builds do not share a name. Nothing is added
    // to tell them apart: the second is not built.
    if (File.Exists(Path.Combine(keptDev, name + ".zip")))
    {
        return Refuse($"A dev build named {dev} is already kept: it was built within this same second. A dev build's name is its time of building, and two do not share one. Run this again.");
    }

    if (Engine(asked.Value("--engine-binary")) is not { } engine || UpgradesFrom(asked.Value("--from"), dev, thisMac) is not { } upgrades)
    {
        return 2;
    }

    Console.WriteLine($"Dev build {dev}, of the tree as it is now.");
    Announce(upgrades);

    Built? built;
    string? release;
    var work = Scratch();
    try
    {
        if (SnapshotUpgrades(upgrades, work) is not { } snapshots)
        {
            return 1;
        }

        upgrades = snapshots;
        if ((built = BuildRelease(repository, dev, thisMac, work)) is null)
        {
            return 1;
        }

        // SECURITY INVARIANT: a release is kept only if it has been seen to work: unzipped, installed into a sandbox
        // by its own installer, every program in it started and exercised against a real engine on test ports.
        Console.WriteLine("Verifying the release...");
        if (await Verification.RunAsync(new ReleaseZip(built.Zip, built.Sha256), engine, ZipsOf(upgrades)) != 0)
        {
            return Refuse("The dev build did not pass verification and was not kept.");
        }

        if ((release = Keep(built.Zip, keptDev, built.Sha256)) is null)
        {
            return 1;
        }
    }
    finally
    {
        Directory.Delete(work, recursive: true);
    }

    Console.WriteLine();
    Say("Dev build", $"{dev}: not version {version}'s release, and never tagged");
    if (isGit)
    {
        var commit = Git("rev-parse", "--verify", "-q", "HEAD");
        Say("Built of", $"the tree as it was, {(commit.ExitCode == 0 ? "at commit " + commit.Output.Trim() : "with no commit that could be read")}{(GitRead("status", "--porcelain").Trim().Length > 0 ? ", with uncommitted changes" : string.Empty)}");
    }

    Say("For", thisMac);
    Say("Holds", $"{built.Manifest.Files.Count} files: the five parts and the documents");
    Say("Manifest", $"SHA-256 {ReleaseManifest.Hash(built.Manifest.ToJson())}");
    Say("Upgrade", SaidOf(upgrades));
    Say("Zip", release);
    Say("Size", $"{new FileInfo(release).Length / 1024.0 / 1024.0:F1} MB");
    Say("SHA-256", built.Sha256);
    Console.WriteLine();
    Console.WriteLine("To install it on a Mac that has no SwitchBoard, from a directory only your account can write. 'plan' changes");
    Console.WriteLine("nothing; INSTALL.md in the folder has the steps that follow it:");
    Console.WriteLine($"  unzip {Quoted(release)} && cd {name} && sudo ./installer/switchboard-install plan");
    Console.WriteLine($"To upgrade a Mac that runs release {Layout.OldestUpgradable} or later, and nothing above this build, with it:");
    Console.WriteLine($"  unzip {Quoted(release)} && cd {name} && sudo ./installer/switchboard-install upgrade");
    return 0;
}

// ---- verify ---------------------------------------------------------------------------------------------------

// Proves the release in a zip, as an upgrade from an earlier one where that is named.
async Task<int> Verify(Asked asked)
{
    var zip = asked.Thing!;
    if (!File.Exists(zip) || !zip.EndsWith(".zip", StringComparison.Ordinal))
    {
        return Misuse("Name the release zip to verify.");
    }

    if (Engine(asked.Value("--engine-binary")) is not { } engine)
    {
        return 2;
    }

    var earlier = asked.Value("--from");
    if (earlier is not null && (!File.Exists(earlier) || !earlier.EndsWith(".zip", StringComparison.Ordinal)))
    {
        return Misuse("--from names the zip of an earlier release, to upgrade from.");
    }

    var work = Scratch();
    try
    {
        var earlierVersion = earlier is null ? null : VersionNamedBy(earlier);
        if (earlier is not null && earlierVersion is null)
        {
            return Refuse(NotNamedAsARelease(earlier));
        }
        List<Upgrade> upgrades = earlier is null ? [] : [new Upgrade(earlierVersion!, Path.GetFullPath(earlier), "named with --from")];
        return SnapshotUpgrades(upgrades, work) is { } snapshots
            ? await Verification.RunAsync(new ReleaseZip(Path.GetFullPath(zip), Sha256Of(zip)), engine, ZipsOf(snapshots)) : 1;
    }
    finally
    {
        Directory.Delete(work, recursive: true);
    }
}

// ---- release --------------------------------------------------------------------------------------------------

// The whole act of releasing a version on this Mac, in one word. The tree has to be the commit, the version
// neither tagged nor kept, and its notes have to begin with it. Then the commit, copied out of Git and nothing
// else, is built as a release, once, and verified, its upgrade proven from the oldest release that can be
// upgraded in place. Only then is the zip kept as the version's release and the tag made, and the tag names
// that zip and its SHA-256, so that whoever holds the zip later can hold it to its tag.
//
// With --elsewhere it is the other of the two ways a version is released: the commit is proven here in the same
// way and tagged, and nothing is kept. That tag names no release, and 'bundle --keep' builds the version's
// release from it, on another machine or on this one. A version is released one way, never both.
async Task<int> Release(Asked asked)
{
    var elsewhere = asked.Has("--elsewhere");
    if (asked.Value("--from") is not null)
    {
        return Misuse("'release', with or without --elsewhere, finds both earlier releases' kept zips itself: the oldest that can be upgraded in place and the newest below this version. --from is for 'bundle' as a check, 'adhoc', and 'verify'.");
    }
    if (Recorded() is not { Version: { } version })
    {
        return Refuse($"There is no version to release: {Recorded().Problem}");
    }

    if (!isGit)
    {
        return Refuse("This is not a Git repository, so there is no commit to release and nothing to tag.");
    }

    if (thisMac is not ("osx-arm64" or "osx-x64"))
    {
        return Refuse($"'{thisMac}' is not a kind of Mac a release can be built for.");
    }

    var tag = "v" + version;
    var head = Git("rev-parse", "--verify", "-q", "HEAD");
    if (head.ExitCode != 0)
    {
        return Refuse("Git could not read HEAD, so no commit is known to release. Nothing was tagged or kept.");
    }

    var commit = head.Output.Trim();
    var changes = GitRead("status", "--porcelain").Split('\n', StringSplitOptions.RemoveEmptyEntries);
    if (changes.Length > 0)
    {
        return Refuse($"The tree has uncommitted changes, in {changes.Length} path(s), so it is not the commit that would be released:\n  "
            + string.Join("\n  ", changes.Take(10)) + (changes.Length > 10 ? "\n  and more" : string.Empty)
            + "\nCommit them or take them out, and run this again. Nothing was tagged or kept.");
    }

    // A version names one build for good: one that is tagged, or kept, has been named already.
    if (Tags()!.Contains(tag))
    {
        return Refuse($"The tag {tag} exists. Tags are not moved, and a version names one build for good: a fix is a new version. Nothing was tagged or kept.");
    }

    if (KeptIn(kept).FirstOrDefault(release => release.Version == version) is { } already)
    {
        return Refuse($"Version {version} is kept already, as {already.File}, and has no tag. Nothing here builds over a kept release. If that zip is what an interrupted release left, remove it by hand and run this again. Nothing was tagged or kept.");
    }

    // A release's public notes begin with the release, and the verification holds a release to that. And every
    // release there is has its section in the private notes before it is made.
    if (NotesNotReady(version) is { } notReady)
    {
        return Refuse($"{notReady} Nothing was tagged or kept.");
    }

    if (Engine(asked.Value("--engine-binary")) is not { } engine || UpgradesFrom(asked.Value("--from"), version, thisMac) is not { } upgrades)
    {
        return 2;
    }

    // What is released has had each of its upgrades proven, here, from the earlier release's own zip. That holds
    // for a version that is only tagged here as well: where it is built, the earlier releases are not at hand,
    // so the tag is what says that their upgrades were proven, and it says so only when they were.
    if (UpgradesNotProven(upgrades) is { } unproven)
    {
        return Refuse($"{unproven} Nothing was tagged or kept.");
    }

    Say("Version", version);
    Say("Commit", commit);
    Console.WriteLine("Building the commit as a release, from a copy of it and nothing else, and verifying that...");
    Announce(upgrades);

    Built? built;
    string? release = null;
    var work = Scratch();
    try
    {
        if (SnapshotUpgrades(upgrades, work) is not { } snapshots || CopyCommit(commit, work) is not { } source)
        {
            return Refuse("The commit or an earlier release could not be copied and checked. Nothing was tagged or kept.");
        }

        upgrades = snapshots;
        if ((built = BuildRelease(source, version, thisMac, Directory.CreateDirectory(Path.Combine(work, "built")).FullName)) is null)
        {
            return Refuse("The commit did not build as a release. Nothing was tagged or kept.");
        }

        Console.WriteLine("Verifying the release...");
        if (await Verification.RunAsync(new ReleaseZip(built.Zip, built.Sha256), engine, ZipsOf(upgrades)) != 0)
        {
            return Refuse("The release built from the commit did not pass verification. Nothing was tagged or kept.");
        }

        // SECURITY INVARIANT: a release is kept only if it has been seen to work: unzipped, installed into a sandbox
        // by its own installer, every program in it started and exercised against a real engine on test ports.
        if (!elsewhere && (release = Keep(built.Zip, kept, built.Sha256)) is null)
        {
            return 1;
        }
    }
    finally
    {
        Directory.Delete(work, recursive: true);
    }

    // An annotated tag, on the commit that was built. A release made here is named by its tag, file and
    // SHA-256, in the words the tags of the releases before it have. One to be built elsewhere names none.
    // A version that is built elsewhere has no earlier release at hand where it is built, so its tag says, in a
    // line for each, that the upgrade was proven here, and from which zip: 'bundle --keep' reads those lines.
    var sha256 = release is null ? null : built.Sha256;
    var proven = string.Join('\n', upgrades.Where(upgrade => upgrade.Zip is not null)
        .Select(upgrade => $"Upgrade proven from release {upgrade.From}, {Path.GetFileName(upgrade.Zip)}, SHA-256 {upgrade.Sha256}, where this was tagged."));
    string[] says = release is not null ? [$"SwitchBoard {version}", $"Release file  {Path.GetFileName(release)}\nSHA-256       {sha256}"]
        :
        [
            $"SwitchBoard {version}",
            "The release of this version is built from this tag by the Release workflow on GitHub. Its SHA-256 is on the release that workflow publishes.",
            .. proven.Length > 0 ? new[] { proven } : [],
        ];
    if (MakeTag(tag, commit, says) is { } failure)
    {
        if (release is not null && failure.CertainlyAbsent)
        {
            File.Delete(release);
            return Refuse($"{failure.Why} The tag is certainly absent. The zip kept by this run was removed: {release}. Nothing is tagged or kept.");
        }

        return Refuse($"{failure.Why} The tag may have been made. {(release is null ? "No zip was kept." : $"The zip is kept at {release}.")} Inspect the tag before doing anything else; do not rebuild this version while it may be tagged.");
    }

    Console.WriteLine();
    Say("Version", version);
    Say("Commit", commit);
    Say("For", thisMac);
    Say("Holds", $"{built.Manifest.Files.Count} files: the five parts and the documents");
    Say("Manifest", $"SHA-256 {ReleaseManifest.Hash(built.Manifest.ToJson())}");
    Say("Upgrade", SaidOf(upgrades));
    if (release is not null)
    {
        Say("Zip", release);
        Say("Size", $"{new FileInfo(release).Length / 1024.0 / 1024.0:F1} MB");
        Say("SHA-256", sha256!);
    }

    Say("Tagged", $"{tag}, annotated, on commit {commit}");
    try
    {
        Console.WriteLine(AnnotationOf(tag).Text.TrimEnd());
    }
    catch (Exception failed) when (failed is GitQuestionFailed or TimeoutException)
    {
        return Refuse($"{failed.Message} The tag may have been made. {(release is null ? "No zip was kept." : $"The zip is kept at {release}.")} Inspect the tag before doing anything else; do not rebuild this version while it may be tagged.");
    }
    Console.WriteLine();
    Console.WriteLine(release is not null
        ? $"Released. This is version {version}'s release, kept here and named by its tag. Nothing was pushed, and this zip is never uploaded to GitHub: the files of a GitHub release are built there."
        : $"Tagged, and nothing was kept: version {version} is to be built elsewhere. Nothing was pushed: pushing the tag is the owner's to do. 'bundle --keep' on the tag's commit then builds its release, as the Release workflow does when it is started on the tag, and 'publish' publishes that there.");
    return 0;
}

// ---- engine ---------------------------------------------------------------------------------------------------

// Fetches the engine a release is verified against, for a Mac that has none installed, such as a build runner.
// It writes one file, <directory>/mihomo, and prints its path and nothing else, so that what calls it can take
// the path. Everything else it has to say goes where errors go.
async Task<int> FetchEngine(string? into)
{
    if (into is null)
    {
        return Misuse("Name the directory the engine is put into: engine --into <directory>.");
    }

    if (thisMac != "osx-arm64")
    {
        return Refuse($"The engine that is fetched is for Apple silicon, and this Mac is '{thisMac}'. No hash is recorded here for another kind, so none is fetched: install mihomo, or name one with --engine-binary.");
    }

    var directory = Path.GetFullPath(into);
    var target = Path.Combine(directory, Layout.EngineBinaryName);
    if (File.Exists(target) || Directory.Exists(target))
    {
        return Refuse($"{target} is there already, and this does not write over what it did not make. Name another directory, or remove it.");
    }

    byte[] fetched;
    try
    {
        // SECURITY INVARIANT: the engine is fetched over HTTPS and nothing less, with TLS 1.2 or later, from the
        // address written above, and wherever that address sends on to is held to the same. It is fetched
        // directly and never through a proxy: on a Mac that runs an engine, the proxy is that engine. No more is
        // read than the bound, however much is sent. One deadline holds over every redirect and the whole body.
        using var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false,
            UseCookies = false,
            ConnectTimeout = TimeSpan.FromSeconds(30),
            SslOptions = { EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13 },
        };
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromMinutes(10) };
        Console.Error.WriteLine($"Fetching mihomo {EngineVersion} for Apple silicon from {EngineAddress} ...");
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(10));
        fetched = await FetchAsync(client, new Uri(EngineAddress), EngineMostFetched, deadline.Token);
    }
    catch (Exception failed) when (failed is HttpRequestException or OperationCanceledException or IOException or InvalidDataException)
    {
        return Refuse($"The engine could not be fetched: {failed.Message} Nothing was written.");
    }

    // SECURITY INVARIANT: what was fetched is used only if it is the file whose SHA-256 is written above. It is
    // held to that as it arrived, before it is unpacked and before anything is written.
    var sha256 = Convert.ToHexStringLower(SHA256.HashData(fetched));
    if (sha256 != EngineSha256)
    {
        return Refuse($"What was fetched is not the engine named here: its SHA-256 is {sha256}, and the one written in this tool is {EngineSha256}. Nothing was unpacked and nothing was written.");
    }

    // Unpacked beside where it will be, under a name of its own, and given its name only when it is whole.
    Directory.CreateDirectory(directory);
    var arriving = Path.Combine(directory, $".{Layout.EngineBinaryName}.{Path.GetRandomFileName()[..6]}");
    try
    {
        using (var packed = new GZipStream(new MemoryStream(fetched), CompressionMode.Decompress))
        using (var unpacked = new FileStream(arriving, new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute | UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute,
        }))
        {
            var buffer = new byte[81920];
            for (long written = 0; await packed.ReadAsync(buffer) is var read and > 0; written += read)
            {
                if (written + read > EngineMostUnpacked)
                {
                    return Refuse($"The engine unpacks to more than {EngineMostUnpacked / 1024 / 1024} MB, which it is not. Nothing was kept of it.");
                }

                await unpacked.WriteAsync(buffer.AsMemory(0, read));
            }
        }

        // The mode is set again, exactly: what a new file gets is narrowed by this process's mask.
        File.SetUnixFileMode(arriving, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute | UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
        File.Move(arriving, target, overwrite: false);
    }
    catch (Exception failed) when (failed is IOException or InvalidDataException or UnauthorizedAccessException)
    {
        return Refuse($"The engine could not be unpacked into {directory}: {failed.Message}");
    }
    finally
    {
        File.Delete(arriving);
    }

    Console.Error.WriteLine($"It is the engine named here: SHA-256 {sha256}, as it was published. Unpacked, with mode 0755.");
    Console.WriteLine(target);
    return 0;
}

// ---- record ---------------------------------------------------------------------------------------------------

// Records the zip the operator vouches for, without asking GitHub or running anything in it. The version
// tag remains the build authorization; this second tag only records the public file on that same commit.
int Record(string named)
{
    if (Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true")
    {
        return Refuse("'record' runs on a Mac, not on GitHub's runner. The Release workflow uses 'publish'.");
    }
    var zip = Path.GetFullPath(named);
    var file = Path.GetFileName(zip);
    if (!File.Exists(zip) || VersionNamedBy(zip) is not { } version)
    {
        return Refuse("Name the published zip, switchboard-<version>-osx-arm64.zip or switchboard-<version>-osx-x64.zip.");
    }
    ReleaseChildren.BeginPublication();
    var tag = "v" + version;
    if (Tags()?.Contains(tag) != true)
    {
        return Refuse($"The version tag {tag} is not here. Fetch the tags before recording its published zip.");
    }
    var pinned = TagObject(tag);
    var annotation = AnnotationAt(pinned, tag);
    if (annotation.Kind != TagKind.Elsewhere)
    {
        return Refuse($"The tag {tag} names its own release. Only a release built elsewhere has a publication record.");
    }
    var publication = "published/" + tag;
    if (HasRef(publication))
    {
        return Refuse($"The tag {publication} is here already. This word replaces or moves no tag.");
    }
    var commit = GitRead("rev-parse", "--verify", pinned + "^{commit}").Trim();
    var work = Scratch();
    try
    {
        // SECURITY INVARIANT: recording runs no earlier program. The hash, manifest and name all come
        // from one private snapshot; the operator, not this offline word, vouches for its publication.
        var snapshot = Path.Combine(work, file);
        File.Copy(zip, snapshot);
        if (VersionIn(snapshot) != version)
        {
            return Refuse($"The zip's version cannot be read as {version} from its manifest. Nothing was recorded.");
        }
        var message = PublicationMessage(version, file, Sha256Of(snapshot), pinned, "Recorded on a Mac from the published zip.");
        var made = Git("tag", "-a", publication, "--cleanup=verbatim", "-m", message, commit);
        if (made.ExitCode != 0)
        {
            return Refuse($"The tag {publication} could not be made. Inspect the tags: this word removes nothing.");
        }

        // Git answered that it made the tag, and what stands there now is asked again. A tag that does not
        // read back as the record asked for is still there, and is said to be, by name: an account that
        // signs its tags, for one, makes a tag that says more than a record does.
        var look = $"It may not be what was meant. Look at it before anything else, with 'git cat-file tag refs/tags/{publication}'; 'status' says how it reads here. This word removes nothing, and nothing was pushed.";
        PublicationRecord? recorded;
        try
        {
            recorded = PublicationOf(version, pinned, annotation);
        }
        catch (Exception failed) when (failed is GitQuestionFailed or TimeoutException)
        {
            return Refuse($"The tag {publication} was made, and it cannot be read back: {failed.Message} {look}");
        }
        if (recorded is null)
        {
            return Refuse($"The tag {publication} is not among the tags here, though Git answered that it was made. Nothing was recorded. This word removes nothing, and nothing was pushed.");
        }
        if (recorded.Text != message)
        {
            return Refuse($"The tag {publication} was made, and it does not read back as the record that was asked for. {look}");
        }
        Say("Publication", $"{recorded.Tag}: {recorded.File}, SHA-256 {recorded.Sha256}");
        Console.WriteLine("This word did not ask GitHub. Whoever runs it vouches for this zip being the published one: hold it to the release's digest on GitHub first. Pushing the tag is the owner's to do; nothing was pushed.");
        return 0;
    }
    finally
    {
        Directory.Delete(work, recursive: true);
    }
}

// ---- publish --------------------------------------------------------------------------------------------------

// Publishes, as the GitHub release of the version's tag, the zip that 'bundle --keep' built from that tag in the
// same run of the Release workflow: the zip, its SHA-256 in a file beside it, the version's notes, and where it
// was built. The files of a GitHub release are built on GitHub's runner and nowhere else, so this runs there
// and nowhere else, and a version whose tag names a release, which was released on a Mac, is never published:
// its zip is never uploaded. The tag has to be on GitHub already: nothing here pushes one.
int Publish()
{
    // SECURITY INVARIANT: a job's output is data, never command text. The workflow's publishing shell has no
    // expression, and this value is checked before any child is started or any Git state is relied on.
    var expectedSha256 = Environment.GetEnvironmentVariable("SWITCHBOARD_RELEASE_SHA256");
    if (expectedSha256 is null || !Regex.IsMatch(expectedSha256, @"\A[0-9a-f]{64}\z"))
    {
        return Refuse("'publish' needs SWITCHBOARD_RELEASE_SHA256 in its own environment: sixty-four lower-case hexadecimal digits from this run's build job. Without that evidence nothing is published.");
    }

    // This keeps an accident out: a zip built on a Mac going up because someone ran the word there. It is no
    // defence against someone who sets these on purpose; what GitHub's runner sets, anyone can set.
    var (run, where, server) = (Environment.GetEnvironmentVariable("GITHUB_RUN_ID"), Environment.GetEnvironmentVariable("GITHUB_REPOSITORY"), Environment.GetEnvironmentVariable("GITHUB_SERVER_URL"));
    if (Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true")
    {
        return Refuse("'publish' runs in the Release workflow on GitHub's runner, and nowhere else: the files of a GitHub release are built there, and a zip built on a Mac is never uploaded. A version released here is released by its tag and its kept zip.");
    }

    // SECURITY INVARIANT: runner metadata is input, checked before it becomes an API path or advice to run.
    if (where is null || !Regex.IsMatch(where, @"\A[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?/[A-Za-z0-9_.-]+\z")
        || where.Split('/').Any(part => part is "." or ".."))
    {
        return Refuse("GITHUB_REPOSITORY is not an owner and a repository name of GitHub's letters. Nothing was published.");
    }
    if (server != "https://github.com")
    {
        return Refuse("GITHUB_SERVER_URL is not https://github.com, the server publication supports. Nothing was published.");
    }
    if (run is null || !Regex.IsMatch(run, @"\A[0-9]+\z"))
    {
        return Refuse("GITHUB_RUN_ID is not digits. Nothing was published.");
    }
    ReleaseChildren.BeginPublication();

    if (Recorded() is not { Version: { } version })
    {
        return Refuse($"There is no version to publish: {Recorded().Problem}");
    }

    if (!isGit)
    {
        return Refuse("This is not a Git repository, so there is no tag whose release this would be.");
    }

    var (tag, name) = ("v" + version, $"switchboard-{version}-{thisMac}.zip");
    // Pin the object once, before deriving either the commit or the annotation. Later local ref movement
    // cannot change the release identity that this invocation compares with GitHub.
    var localObject = TagObject(tag);
    var annotation = AnnotationAt(localObject, tag);
    var commit = GitRead("rev-parse", "--verify", "-q", localObject + "^{commit}").Trim();
    var head = GitRead("rev-parse", "--verify", "-q", "HEAD").Trim();

    // SECURITY INVARIANT: the files of a GitHub release are built on GitHub's runner and nowhere else. A tag that
    // names a release was made by 'release' on a Mac, which kept that release there: its zip is never uploaded.
    if (annotation.Sha256 is { } released)
    {
        return Refuse($"The tag {tag} names its release: SHA-256 {released}. Version {version} was released where it was tagged, on a Mac, and a zip built on a Mac is never uploaded to a GitHub release. Nothing was published.");
    }

    if (commit != head || GitRead("status", "--porcelain").Trim().Length > 0)
    {
        return Refuse($"The tag {tag} is on commit {commit}, and what is checked out is not that commit, unchanged. The notes that are published are read from the tree, so check the tag out first.");
    }

    var zip = Path.Combine(kept, name);
    if (!File.Exists(zip))
    {
        return Refuse($"Version {version}'s release is not here: {zip}. It is what 'bundle --keep' built from the tag in this run of the workflow, carried over from the job that built it.");
    }

    if (NotesOf(version) is not { Section: { } notes })
    {
        return Refuse(NotesOf(version).Problem!);
    }

    var work = Scratch();
    string? gh = null;
    long? releaseId = null;
    var creationMayHaveHappened = false;
    var checkedDraft = false;
    var publicChecked = false;
    try
    {
        // SECURITY INVARIANT: what is published is the kept zip whose hash the build job wrote after
        // verification in this workflow run. The snapshot checked here is also the file handed to gh.
        var snapshot = Path.Combine(work, name);
        File.Copy(zip, snapshot);
        zip = snapshot;
        var sha256 = Sha256Of(zip);
        if (sha256 != expectedSha256)
        {
            return Refuse($"The zip is not what this run built and verified: SHA-256 {sha256}, expected {expectedSha256}. Nothing was published.");
        }

        var folder = Path.Combine(work, "unzipped", Path.GetFileNameWithoutExtension(zip));
        if (Run(work, "/usr/bin/unzip", "-q", zip, "-d", Path.Combine(work, "unzipped")) != 0
            || new DirectoryReleaseSource(new MacSystem(), folder) is var source && (source.Verify().Count > 0 || source.Manifest?.Version != version))
        {
            return Refuse($"{zip} is not a release of version {version} that matches its own manifest, so it is not published.");
        }

        if ((gh = FindOnPath("gh")) is null)
        {
            return Refuse("gh, GitHub's command, is not installed, and it is what publishes: it holds the credentials, which this tool never reads. Nothing was published.");
        }

        var onGitHub = Capture(repository, gh, ["api", "--hostname", "github.com", $"repos/{where}/git/ref/tags/{tag}"]);
        if (onGitHub.ExitCode != 0)
        {
            return Refuse($"The tag {tag} is not on GitHub, or gh could not ask: {FirstLine(onGitHub.Error)}\nPushing the tag is the owner's to do, and nothing here does it. Nothing was published.");
        }

        if (!SameTag(onGitHub.Output, localObject))
        {
            return Refuse($"The tag {tag} on GitHub is not the annotated tag here, or its object could not be read. Nothing was published. Check the two tags; this tool moves neither.");
        }

        var existing = Capture(repository, gh, ["api", "--hostname", "github.com", "--paginate", "--slurp", $"repos/{where}/releases"]);
        if (existing.ExitCode != 0 || ListedRelease(existing.Output, tag) is not { } listed)
        {
            return Refuse("GitHub's releases could not be read, so whether this tag already has a release is unknown. Nothing was published.");
        }

        // SECURITY INVARIANT: only GitHub's own HTTP 404 with its Not Found answer is absence. An
        // unreadable ref, a failed question or a record without a public release authorizes no creation.
        var publication = "published/" + tag;
        var recordQuestion = GitHubPublication(gh, where, publication);
        if (!recordQuestion.Known)
            return Refuse($"The publication record {publication} on GitHub is unknown. Nothing was created.");

        // The SHA-256 beside the zip, as shasum writes and checks it; and the notes: the version's own section,
        // then the file and its SHA-256, the run that built and verified it, and where its upgrades were proven,
        // which is not that run: the tag says where, in the lines 'release --elsewhere' wrote.
        var beside = Path.Combine(work, name + ".sha256");
        File.WriteAllText(beside, $"{sha256}  {name}\n");
        var recordMessage = PublicationMessage(version, name, sha256, localObject, $"Published by the Release workflow on GitHub, run {run}.");
        var recordPayload = Path.Combine(work, "publication.json");
        WriteJson(recordPayload, writer =>
        {
            writer.WriteString("tag", publication);
            writer.WriteString("message", recordMessage);
            writer.WriteString("object", commit);
            writer.WriteString("type", "commit");
        });
        // Prepare the file before publication as well: even a cleanup failure that closes the directory
        // to new entries must not prevent the last record step from using its existing writable files.
        File.WriteAllText(Path.Combine(work, "publication-ref.json"), string.Empty);
        var before = version.Contains('-', StringComparison.Ordinal);
        if (listed.Id is { } already)
        {
            releaseId = already;
            var publicRelease = Capture(repository, gh, ["api", "--hostname", "github.com", $"repos/{where}/releases/{already}"]);
            if (listed.Draft != false || publicRelease.ExitCode != 0
                || !HasBoth(publicRelease.Output, already, tag, name, before, false, sha256, new FileInfo(zip).Length, Sha256Of(beside), new FileInfo(beside).Length))
            {
                return PublicationFailed(gh, where, tag, already, false, "The release is on GitHub already, and is not this run's exact public release with both files. Nothing is published over one.");
            }
            publicChecked = true;
            // SECURITY INVARIANT: a retry writes or accepts a record only while GitHub still names
            // this annotated version tag object, after this run's exact public assets were read back.
            var retryTag = Capture(repository, gh, ["api", "--hostname", "github.com", $"repos/{where}/git/ref/tags/{tag}"]);
            if (retryTag.ExitCode != 0 || !SameTag(retryTag.Output, localObject))
                return Refuse($"The release is on GitHub already, but its version tag changed or cannot be read again. Its publication record was not changed. This tool moves or deletes no tag and replaces no release.");
            if (!recordQuestion.Absent)
            {
                if (!SamePublicationOnGitHub(gh, where, publication, recordQuestion.Object!, commit, version, recordMessage, sameRun: false))
                    return Refuse($"The release is on GitHub already, but its publication record {publication} says something else or cannot be read. This tool moves or deletes no tag and replaces no release.");
                Say("Published already", $"{tag}, exactly as this run built it; its matching publication record {publication} is here already");
                return 0;
            }
            if (!WritePublication(gh, where, publication, commit, version, recordMessage, recordPayload, work))
                return PublicationRecordFailed(gh, where, publication);
            Say("Published already", $"{tag}, exactly as this run built it; its record was missing and is written now");
            Say("Publication", publication);
            return 0;
        }
        if (!recordQuestion.Absent)
            return Refuse($"The publication record {publication} is on GitHub with no public release for {tag}. Nothing was created.");
        var upgrades = annotation.Upgrades;
        var text = Path.Combine(work, "notes.md");
        File.WriteAllText(text, $"{notes}\n\n---\n\n`{name}`: SHA-256 `{sha256}`\n\n"
            + $"Built from tag `{tag}`, commit `{commit}`, on GitHub's macOS runner, and verified there, without an upgrade from an earlier release: {server}/{where}/actions/runs/{run}\n"
            + (upgrades.Count == 0 ? string.Empty : "\nThe tag says of the upgrades:\n\n" + string.Join('\n', upgrades.Select(line => "- " + line)) + "\n"));

        // A version with a dash in its name, such as 0.3.0-beta.1, comes before the version itself: a prerelease.
        // SECURITY INVARIANT: a release becomes public only after its draft holds exactly the two assets
        // sent, with their sizes and SHA-256 digests. A failure leaves the draft private, with a recovery action.
        var creation = Path.Combine(work, "create.json");
        using (var createdFile = File.Create(creation))
        using (var writer = new Utf8JsonWriter(createdFile))
        {
            writer.WriteStartObject();
            writer.WriteString("tag_name", tag);
            writer.WriteString("name", $"SwitchBoard {version}");
            writer.WriteString("body", File.ReadAllText(text));
            writer.WriteBoolean("draft", true);
            writer.WriteBoolean("prerelease", before);
            writer.WriteEndObject();
        }
        // Once this child is attempted, even an exception or a lost response can mean a draft was created.
        creationMayHaveHappened = true;
        var created = Capture(repository, gh, ["api", "--hostname", "github.com", "--method", "POST", $"repos/{where}/releases", "--input", creation]);
        // An ID is taken only from a creation that ended well. What a gh that failed, or was stopped at its
        // deadline, had printed is not its answer: the list of releases is asked what is there instead.
        releaseId = created.ExitCode == 0 ? IdOf(created.Output) : null;
        if (created.ExitCode != 0 || releaseId is null)
        {
            return PublicationFailed(gh, where, tag, releaseId, checkedDraft, "The draft could not be created and identified as asked.");
        }

        // Upload and inspect the ID returned by our creation, never a draft looked up by its tag.
        foreach (var asset in new[] { zip, beside })
        {
            var uploaded = CaptureUpload(repository, gh,
                ["api", "--hostname", "github.com", "--method", "POST", $"https://uploads.github.com/repos/{where}/releases/{releaseId}/assets?name={Uri.EscapeDataString(Path.GetFileName(asset))}",
                 "--header", "Content-Type: application/octet-stream", "--input", asset]);
            if (uploaded.ExitCode != 0)
            {
                return PublicationFailed(gh, where, tag, releaseId, checkedDraft, "The assets could not all be uploaded.");
            }
        }

        var drafted = Capture(repository, gh, ["api", "--hostname", "github.com", $"repos/{where}/releases/{releaseId}"]);
        if (drafted.ExitCode != 0 || !HasBoth(drafted.Output, releaseId.Value, tag, name, before, true, sha256, new FileInfo(zip).Length, Sha256Of(beside), new FileInfo(beside).Length))
        {
            return PublicationFailed(gh, where, tag, releaseId, checkedDraft, $"The draft's identity, state and assets do not read back as sent. {ReadbackOf(drafted)}");
        }
        checkedDraft = true;

        // SECURITY INVARIANT: the checked draft is opened only while GitHub still names the pinned local tag
        // object. An owner-configured tag ruleset preventing updates and deletions closes the remaining race.
        var stillTagged = Capture(repository, gh, ["api", "--hostname", "github.com", $"repos/{where}/git/ref/tags/{tag}"]);
        if (stillTagged.ExitCode != 0 || !SameTag(stillTagged.Output, localObject))
        {
            return PublicationFailed(gh, where, tag, releaseId, checkedDraft, "The tag changed on GitHub, or its binding could not be read again. The checked draft was not made public.");
        }

        var opening = Path.Combine(work, "open.json");
        File.WriteAllText(opening, "{\"draft\":false}");
        if (Capture(repository, gh, ["api", "--hostname", "github.com", "--method", "PATCH", $"repos/{where}/releases/{releaseId}", "--input", opening]).ExitCode != 0)
        {
            return PublicationFailed(gh, where, tag, releaseId, checkedDraft, "The fully checked draft could not be made public as asked.");
        }

        var published = Capture(repository, gh, ["api", "--hostname", "github.com", $"repos/{where}/releases/{releaseId}"]);
        if (published.ExitCode != 0 || !HasBoth(published.Output, releaseId.Value, tag, name, before, false, sha256, new FileInfo(zip).Length, Sha256Of(beside), new FileInfo(beside).Length))
        {
            return PublicationFailed(gh, where, tag, releaseId, checkedDraft, $"The public release does not read back as asked. {ReadbackOf(published)}");
        }
        publicChecked = true;
        if (!WritePublication(gh, where, publication, commit, version, recordMessage, recordPayload, work))
            return PublicationRecordFailed(gh, where, publication);

        Console.WriteLine();
        Say("Published", $"{tag}, as \"SwitchBoard {version}\"{(before ? ", a prerelease" : string.Empty)}");
        Say("Files", $"{name}\n{name}.sha256");
        Say("SHA-256", sha256);
        Say("Commit", commit);
        Say("Publication", $"{publication}, written and read back on that commit");
        return 0;
    }
    catch (Exception failed)
    {
        return publicChecked && gh is not null
            ? PublicationRecordFailed(gh, where, "published/" + tag)
            : creationMayHaveHappened && gh is not null
            ? PublicationFailed(gh, where, tag, releaseId, checkedDraft, $"Publication stopped after a child or file operation failed ({failed.GetType().Name}).")
            : Refuse($"Publication stopped before creation ({failed.GetType().Name}). Nothing was published.");
    }
    finally
    {
        try
        {
            Directory.Delete(work, recursive: true);
        }
        catch (Exception failed)
        {
            Console.Error.WriteLine($"Scratch cleanup failed separately ({failed.GetType().Name}): {work}. Remove this directory by hand. The publication result above still holds.");
        }
    }
}

// Read the status as well as the ref. gh failing to ask, even with words saying Not Found, is unknown.
GitHubPublicationQuestion GitHubPublication(string gh, string where, string tag)
{
    var answer = Capture(repository, gh, ["api", "--hostname", "github.com", "--include", $"repos/{where}/git/ref/tags/{tag}"]);
    try
    {
        var pieces = answer.Output.Replace("\r\n", "\n", StringComparison.Ordinal).Split("\n\n", 2, StringSplitOptions.None);
        if (pieces.Length != 2) return new(false, false, null);
        using var body = JsonDocument.Parse(pieces[1]);
        var status = pieces[0].Split('\n')[0];
        // SECURITY INVARIANT: only what gh printed and then ended by itself is its answer. A gh that was stopped
        // at its deadline is answered for with -1, and one that a signal ended with 128 and the signal's number.
        // What either printed before that, a whole "not there" included, is not what GitHub said: it is unknown.
        var endedByItselfUnsuccessfully = answer.ExitCode is > 0 and < 128;
        if (endedByItselfUnsuccessfully && Regex.IsMatch(status, @"\AHTTP/[0-9.]+ 404(?: .*|)\z")
            && body.RootElement.GetProperty("message").GetString() == "Not Found") return new(true, true, null);
        if (answer.ExitCode != 0 || !Regex.IsMatch(status, @"\AHTTP/[0-9.]+ 200(?: .*|)\z")) return new(false, false, null);
        var root = body.RootElement;
        var pointed = root.GetProperty("object");
        var identity = pointed.GetProperty("sha").GetString();
        return root.GetProperty("ref").GetString() == "refs/tags/" + tag && pointed.GetProperty("type").GetString() == "tag"
            && identity is not null && Regex.IsMatch(identity, @"\A[0-9a-f]{40}\z")
            ? new(true, false, identity) : new(false, false, null);
    }
    catch (Exception unreadable) when (unreadable is JsonException or KeyNotFoundException or InvalidOperationException)
    {
        return new(false, false, null);
    }
}

// SECURITY INVARIANT: the public release is never undone to repair its record. Create an annotated
// object, create its new ref, then read both back; no tag update, deletion or branch write is possible here.
bool WritePublication(string gh, string where, string tag, string commit, string version, string message, string payload, string work)
{
    var made = Capture(repository, gh, ["api", "--hostname", "github.com", "--method", "POST", $"repos/{where}/git/tags", "--input", payload]);
    var identity = ObjectIdOf(made.Output);
    if (made.ExitCode != 0 || identity is null) return false;
    var reference = Path.Combine(work, "publication-ref.json");
    WriteJson(reference, writer =>
    {
        writer.WriteString("ref", "refs/tags/" + tag);
        writer.WriteString("sha", identity);
    });
    if (Capture(repository, gh, ["api", "--hostname", "github.com", "--method", "POST", $"repos/{where}/git/refs", "--input", reference]).ExitCode != 0) return false;
    var read = GitHubPublication(gh, where, tag);
    return read.Known && !read.Absent && read.Object == identity
        && SamePublicationOnGitHub(gh, where, tag, identity, commit, version, message, sameRun: true);
}

static void WriteJson(string path, Action<Utf8JsonWriter> fields)
{
    using var file = File.Create(path);
    using var writer = new Utf8JsonWriter(file);
    writer.WriteStartObject();
    fields(writer);
    writer.WriteEndObject();
}

static string? ObjectIdOf(string answer)
{
    try
    {
        using var body = JsonDocument.Parse(answer);
        var identity = body.RootElement.GetProperty("sha").GetString();
        return identity is not null && Regex.IsMatch(identity, @"\A[0-9a-f]{40}\z") ? identity : null;
    }
    catch (Exception unreadable) when (unreadable is JsonException or KeyNotFoundException or InvalidOperationException)
    {
        return null;
    }
}

bool SamePublicationOnGitHub(string gh, string where, string tag, string identity, string commit, string version, string expected, bool sameRun)
{
    var answer = Capture(repository, gh, ["api", "--hostname", "github.com", $"repos/{where}/git/tags/{identity}"]);
    if (answer.ExitCode != 0) return false;
    try
    {
        using var body = JsonDocument.Parse(answer.Output);
        var root = body.RootElement;
        var pointed = root.GetProperty("object");
        var message = root.GetProperty("message").GetString();
        if (root.GetProperty("sha").GetString() != identity || root.GetProperty("tag").GetString() != tag
            || pointed.GetProperty("type").GetString() != "commit" || pointed.GetProperty("sha").GetString() != commit || message is null)
            return false;
        // What GitHub hands back is held as the reader holds a record: the same text, with one line feed at
        // its end or none. No other difference is this record.
        var (handedBack, sent) = (WithoutItsLineFeed(message), WithoutItsLineFeed(expected));
        if (sameRun) return handedBack == sent;
        // A retry may have another workflow run id. Every other byte, including the recorder's kind,
        // stays bound to this run's build and annotated version tag object.
        return ReadPublication(message, version).Record is not null
            && Regex.Replace(handedBack, @"run [0-9]+\.\z", "run .") == Regex.Replace(sent, @"run [0-9]+\.\z", "run .");
    }
    catch (Exception unreadable) when (unreadable is JsonException or KeyNotFoundException or InvalidOperationException)
    {
        return false;
    }
}

int PublicationRecordFailed(string gh, string where, string tag)
{
    ReleaseChildren.BeginRecovery();
    // What is said of the record is what GitHub answers now, and the ways to finish are the ones that fit it.
    // A record made on a Mac has to be pushed, and a tag GitHub already has is not pushed over: 'record' is a
    // way to finish only where the record is certainly missing.
    var state = "its record could not be read and may be missing or different";
    var finish = "Run the Publish job again with this same verified zip: it asks GitHub for the record again, writes it if it is certainly missing, reads it if it is there, and refuses while it cannot tell. 'record' on a Mac fits only if GitHub turns out to have no tag of that name.";
    try
    {
        var now = GitHubPublication(gh, where, tag);
        if (now.Known && now.Absent)
        {
            state = "its record is missing";
            finish = "Run the Publish job again with this same verified zip, or run 'record <published zip>' on a Mac after holding it to GitHub's release digest.";
        }
        else if (now.Known)
        {
            state = $"its record ref names tag object {now.Object}, but the record was not written and read back as asked";
            finish = "Run the Publish job again with this same verified zip: it reads the record GitHub has, ends well if that is this release's record, and refuses if it says anything else. 'record' on a Mac does not fit: GitHub has a tag of that name, and a Mac's could not be pushed over it.";
        }
    }
    catch (Exception)
    {
        // Unknown recovery state never replaces the known public release or authorizes a tag change.
    }
    return Refuse($"The release is public with both files and stays so; {state}, for {tag}. {finish} Do not rebuild the version. This tool has moved or deleted no tag and removed nothing on GitHub.");
}

static bool SameTag(string answer, string localObject)
{
    try
    {
        using var tag = JsonDocument.Parse(answer);
        var pointed = tag.RootElement.GetProperty("object");
        return pointed.GetProperty("type").GetString() == "tag" && pointed.GetProperty("sha").GetString() == localObject;
    }
    catch (Exception unreadable) when (unreadable is JsonException or KeyNotFoundException or InvalidOperationException)
    {
        return false;
    }
}

// Only the metadata checked above is reported, never a release body or any credential, and only from a read
// that ended well: what a gh that failed, or was stopped at its deadline, had printed was not read back.
static string ReadbackOf((int ExitCode, string Output, string Error) answer)
{
    if (answer.ExitCode != 0)
    {
        return "The release metadata could not be read.";
    }

    try
    {
        using var json = JsonDocument.Parse(answer.Output);
        var release = json.RootElement;
        return $"Read back: ID {release.GetProperty("id").GetInt64()}, tag {release.GetProperty("tag_name").GetString()}, draft {release.GetProperty("draft").GetBoolean()}, prerelease {release.GetProperty("prerelease").GetBoolean()}; assets: "
            + string.Join(", ", release.GetProperty("assets").EnumerateArray().Select(asset => $"{asset.GetProperty("name").GetString()}, {asset.GetProperty("size").GetInt64()} bytes, {asset.GetProperty("digest").GetString()}")) + ".";
    }
    catch (Exception unreadable) when (unreadable is JsonException or KeyNotFoundException or InvalidOperationException or FormatException)
    {
        return "The release metadata could not be read.";
    }
}

static bool HasBoth(string answer, long id, string tag, string name, bool before, bool draft, string sha256, long size, string besideSha256, long besideSize)
{
    try
    {
        using var release = JsonDocument.Parse(answer);
        var files = release.RootElement.GetProperty("assets").EnumerateArray().ToList();
        return release.RootElement.GetProperty("id").GetInt64() == id
            && release.RootElement.GetProperty("tag_name").GetString() == tag
            && files.Count == 2 && files.Any(file => Matches(file, name, sha256, size))
            && files.Any(file => Matches(file, name + ".sha256", besideSha256, besideSize))
            && release.RootElement.GetProperty("prerelease").GetBoolean() == before
            && release.RootElement.GetProperty("draft").GetBoolean() == draft;
    }
    catch (Exception unreadable) when (unreadable is JsonException or KeyNotFoundException or InvalidOperationException or FormatException)
    {
        return false;
    }

    static bool Matches(JsonElement file, string name, string hash, long size) =>
        file.GetProperty("name").GetString() == name && file.GetProperty("size").GetInt64() == size
            && file.GetProperty("digest").GetString() == "sha256:" + hash;
}

// IDs come only from a creation response or a successful recovery listing, never from a by-tag draft lookup.
static long? IdOf(string answer)
{
    try
    {
        using var json = JsonDocument.Parse(answer);
        return json.RootElement.GetProperty("id").GetInt64() is > 0 and var id ? id : null;
    }
    catch (Exception unreadable) when (unreadable is JsonException or KeyNotFoundException or InvalidOperationException or FormatException)
    {
        return null;
    }
}

static (long? Id, bool? Draft)? ListedRelease(string answer, string tag)
{
    try
    {
        using var json = JsonDocument.Parse(answer);
        // --paginate --slurp gives one array per page. Accept a single page too, for an API stand-in.
        var pages = json.RootElement.EnumerateArray().ToList();
        var releases = pages.SelectMany(page => page.ValueKind == JsonValueKind.Array ? page.EnumerateArray().ToArray() : new[] { page });
        var matching = releases.Where(release => release.GetProperty("tag_name").GetString() == tag).ToList();
        return matching.Count == 0 ? (null, null)
            : matching.Count == 1 && matching[0].GetProperty("id").GetInt64() is > 0 and var id
                ? (id, matching[0].GetProperty("draft").GetBoolean()) : null;
    }
    catch (Exception unreadable) when (unreadable is JsonException or KeyNotFoundException or InvalidOperationException or FormatException)
    {
        return null;
    }
}

int PublicationFailed(string gh, string where, string tag, long? id, bool checkedDraft, string why)
{
    ReleaseChildren.BeginRecovery();
    var state = "its state could not be read; a public release may be there";
    try
    {
        var now = Capture(repository, gh, id is { } known
            ? ["api", "--hostname", "github.com", $"repos/{where}/releases/{known}"]
            : ["api", "--hostname", "github.com", "--paginate", "--slurp", $"repos/{where}/releases"]);
        if (now.ExitCode == 0)
        {
            if (id is null && ListedRelease(now.Output, tag) is { } listed)
            {
                id = listed.Id;
                state = listed.Draft is null ? "no release is there" : listed.Draft.Value ? "a draft is there" : "a public release is there";
            }
            else if (id is not null)
            {
                using var release = JsonDocument.Parse(now.Output);
                if (release.RootElement.GetProperty("id").GetInt64() == id)
                {
                    state = (release.RootElement.GetProperty("draft").GetBoolean() ? "a draft is there" : "a public release is there")
                        + (release.RootElement.GetProperty("tag_name").GetString() == tag ? string.Empty : ", with an unexpected tag");
                }
            }
        }
    }
    catch (Exception)
    {
        // A failed recovery child is itself unknown state; it must never replace the recovery report.
    }
    var inspect = id is { } observed ? $"gh api --hostname github.com {Quoted($"repos/{where}/releases/{observed}", always: true)}" : $"gh api --hostname github.com --paginate {Quoted($"repos/{where}/releases", always: true)}";
    var draftAdvice = checkedDraft
        ? "If it remains a draft, it was a fully checked draft before publication was attempted; inspect the tag binding and assets before deciding whether to publish it by ID or remove it and retry with this same verified zip."
        : "If it is a draft, inspect and remove that unverified draft before retrying with this same verified zip.";
    return Refuse($"{why} GitHub now: {state}, for {tag}{(id is { } found ? $", release ID {found}" : string.Empty)}. Inspect it with:\n  {inspect}\n{draftAdvice} If it is public, check its assets before doing anything else. Do not rebuild the version. This tool has removed nothing on GitHub.");
}

// ---- what a word is given, and what the tree says -------------------------------------------------------------

// What a word was given: the one thing it takes that is no option, where it takes one, and each option under
// its name. Nothing, after saying what was wrong and the usage, when the word was given something it does not
// take, or not what it needs.
Asked? Taking(string? thing, string[] switches, string[] valued)
{
    var (positional, options) = (new List<string>(), new Dictionary<string, string?>(StringComparer.Ordinal));
    for (var index = 1; index < args.Length; index++)
    {
        var argument = args[index];
        if (!argument.StartsWith('-'))
        {
            positional.Add(argument);
        }
        else if (options.ContainsKey(argument))
        {
            Misuse($"{argument} is given twice.");
            return null;
        }
        else if (switches.Contains(argument))
        {
            options[argument] = null;
        }
        else if (!valued.Contains(argument))
        {
            Misuse($"'{args[0]}' takes no {argument}.");
            return null;
        }
        else if (index + 1 >= args.Length || args[index + 1].StartsWith("--", StringComparison.Ordinal))
        {
            Misuse($"{argument} needs a value.");
            return null;
        }
        else
        {
            options[argument] = args[++index];
        }
    }

    if (positional.Count != (thing is null ? 0 : 1))
    {
        Misuse(thing is null ? $"'{args[0]}' takes nothing but its options, and was given '{positional[0]}'."
            : positional.Count == 0 ? $"Name {thing}."
            : $"'{args[0]}' takes {thing} and its options, and was given more: '{positional[1]}'.");
        return null;
    }

    return new Asked(positional.FirstOrDefault(), options);
}

int Misuse(string what)
{
    Console.Error.WriteLine(what);
    Console.Error.WriteLine();
    Console.Error.WriteLine(Usage);
    return 2;
}

static int Refuse(string why)
{
    Console.Error.WriteLine(why);
    return 1;
}

// A label and what it has: the label in a column of its own, and each further line of a value beneath the first.
static void Say(string label, string value) =>
    Console.WriteLine($"{label,-18} {value.Replace("\n", "\n" + new string(' ', 19), StringComparison.Ordinal)}");

// The version being worked on, as VERSION at the repository's root has it: one line, and a name that 'set'
// would have written. Otherwise nothing, and why.
(string? Version, string? Problem) Recorded()
{
    if (!File.Exists(versionFile))
    {
        return (null, "there is no VERSION at the repository's root. 'set <version>' writes it.");
    }

    var lines = File.ReadAllText(versionFile).Split('\n');
    if (lines.Length > 2 || (lines.Length == 2 && lines[1].Length > 0))
    {
        return (null, "VERSION holds more than one line. It is one line, the version, and 'set <version>' writes it.");
    }

    return NotAVersion(lines[0]) is { } why ? (null, $"VERSION holds '{lines[0]}', which cannot be the version. {why}") : (lines[0], null);
}

// Why a name cannot be a version's, or nothing when it can. A version is MAJOR.MINOR.PATCH, or that on its way
// there, with -alpha.N or -beta.N. Whether the installer accepts a name, and whether it can place it in the
// order of releases, are the installer's own rules, asked of the installer's code. A dev build's name is placed
// too, and is no version: 'adhoc' gives it, by the time of building.
static string? NotAVersion(string name) =>
    !ReleaseManifest.IsSafeVersion(name) ? "The installer would not accept it as a release's name: it takes letters, digits, dots, and dashes, as in 0.3.0."
    : name.Contains("-dev", StringComparison.OrdinalIgnoreCase) ? "A name with '-dev' in it is a dev build's, which 'adhoc' names by its time of building, and is no version."
    : ReleaseOrder.Place(name) is null ? "The installer could not place it in the order of releases. A version is MAJOR.MINOR.PATCH, as in 0.3.0, or that with -alpha.N or -beta.N, N from 1, as in 0.3.0-beta.1."
    : null;

// The releases kept in a directory, by the names of their zips, switchboard-<version>-<runtime>.zip, in the
// order of their names. Anything else in there is not a release, and is not looked at.
static List<Kept> KeptIn(string directory) =>
    !Directory.Exists(directory)
        ? []
        : [.. Directory.GetFiles(directory, "switchboard-*.zip")
            .Select(file => Regex.Match(Path.GetFileName(file), @"^switchboard-(?<version>.+)-(?<runtime>osx-arm64|osx-x64)\.zip$") is { Success: true } named
                ? new Kept(file, named.Groups["version"].Value, named.Groups["runtime"].Value)
                : null)
            .OfType<Kept>()
            .OrderBy(release => release.File, StringComparer.Ordinal)];

// Keeps a zip under its own name in a directory, and never in place of another: it is copied in beside the
// name it will have and then given that name, which fails when the name is taken. Says the path it is kept
// at, or nothing after saying why it was not kept.
static string? Keep(string zipped, string directory, string expectedSha256) =>
    ReleaseFiles.Keep(zipped, directory, expectedSha256);

// The engine a release is verified against: the one that was named, or the mihomo on the path. The installer
// follows no link, so it is given the file itself: a program found on the path is often a link to where a
// package manager keeps it.
static string? Engine(string? named)
{
    var engine = named ?? FindOnPath("mihomo");
    if (engine is null || !File.Exists(engine))
    {
        Console.Error.WriteLine("A release is verified against a real engine. Name one with --engine-binary <mihomo>.");
        return null;
    }

    return WithNoLinkOnTheWay(engine);
}

// A path to the same file with no link in it: whatever part of the path is a link is followed, as often as it
// takes. On a Mac /tmp is one, and a program on the path is often another.
static string WithNoLinkOnTheWay(string path)
{
    var real = Path.GetFullPath(path);
    for (var followed = 0; followed < 40; followed++)
    {
        var (parts, walked, link) = (real.Split('/', StringSplitOptions.RemoveEmptyEntries), "/", false);
        for (var index = 0; index < parts.Length && !link; index++)
        {
            var next = Path.Combine(walked, parts[index]);
            if (new FileInfo(next).LinkTarget is { } target)
            {
                real = Path.GetFullPath(Path.Combine([Path.GetFullPath(target, walked), .. parts[(index + 1)..]]));
                link = true;
            }

            walked = next;
        }

        if (!link)
        {
            return real;
        }
    }

    return real;
}

// The earlier releases an upgrade is proven from, each with its zip where that is at hand, and what to say of it.
// An upgrade is proven from the release itself, from its own zip as it was handed over, and from two places: the
// oldest release that can be upgraded in place, and the newest release below this one, of what is tagged and
// what is kept, which is what a Mac that is kept up to date runs. Where a zip is not kept, nothing stands in
// for it: that upgrade is not proven, and that is said. Where one zip is named, that one alone is proven from.
// Nothing, after saying why, when what was named is not a zip.
List<Upgrade>? UpgradesFrom(string? named, string version, string runtime)
{
    if (named is not null)
    {
        if (!File.Exists(named) || !named.EndsWith(".zip", StringComparison.Ordinal))
        {
            Console.Error.WriteLine("--from names the zip of an earlier release, to upgrade from.");
            return null;
        }

        var zip = Path.GetFullPath(named);
        if (VersionNamedBy(zip) is not { } earlierVersion)
        {
            Refuse(NotNamedAsARelease(zip));
            return null;
        }
        return [new Upgrade(earlierVersion, zip, $"proven from {zip}, which was named, and from no other")];
    }

    var (oldest, place) = (Layout.OldestUpgradable, ReleaseOrder.Place(version));
    var from = new List<(string Release, string What)>();
    if (ReleaseOrder.Numbered(version) != ReleaseOrder.Numbered(oldest))
    {
        from.Add((oldest, "the oldest that can be upgraded in place"));
    }

    var newest = (Tags() ?? []).Select(tag => tag[1..]).Concat(KeptIn(kept).Select(release => release.Version)).Distinct(StringComparer.Ordinal)
        .Select(release => (Release: release, Place: ReleaseOrder.Place(release)))
        .Where(release => release.Place is { DevTime: null } && place is not null && release.Place.Value.CompareTo(place.Value) < 0)
        .OrderBy(release => release.Place!.Value)
        .Select(release => release.Release)
        .LastOrDefault();
    if (newest is not null && ReleaseOrder.Place(newest)!.Value.CompareTo(ReleaseOrder.Place(oldest)!.Value) > 0)
    {
        from.Add((newest, "the newest below this one"));
    }

    return
    [
        .. from.Select(earlier => Path.Combine(kept, $"switchboard-{earlier.Release}-{runtime}.zip") is var zip && File.Exists(zip)
            ? new Upgrade(earlier.Release, zip, $"proven from release {earlier.Release}, {earlier.What}, with {zip}")
            : new Upgrade(earlier.Release, null, $"NOT PROVEN from release {earlier.Release}, {earlier.What}: its zip is not kept as {zip}, and nothing stands in for it")),
    ];
}

// An annotation is always read from the pinned object, through the same strict reader. A malformed
// declaration is never absence, including when the tag belongs to an earlier upgrade baseline.
TagAnnotation AnnotationOf(string tag) => AnnotationAt(TagObject(tag), tag);

// SECURITY INVARIANT: an answered exact ref list alone proves local absence. Prefix matches are not this tag.
bool HasRef(string tag) => GitRead("for-each-ref", "--format=%(refname)", $"refs/tags/{tag}")
    .Split('\n', StringSplitOptions.RemoveEmptyEntries).Contains("refs/tags/" + tag, StringComparer.Ordinal);

ReleaseHashRecord? ReleaseHash(string version, string file)
{
    var tag = "v" + version;
    if (Tags()?.Contains(tag) != true)
    {
        return version == HistoricalRelease ? new(tag, file, HistoricalReleaseSha256) : null;
    }
    var pinned = TagObject(tag);
    var annotation = AnnotationAt(pinned, tag);
    var publication = PublicationOf(version, pinned, annotation);
    if (annotation.Kind == TagKind.Here) return new(tag, file, annotation.Sha256!);
    if (publication is null)
    {
        throw new GitQuestionFailed($"The earlier release {version}'s publication is not recorded here in published/{tag}: fetch the tags; if GitHub has none, 'record' makes it from the published zip. Nothing of it was run.");
    }
    if (publication.File != file)
    {
        throw new GitQuestionFailed($"The publication tag {publication.Tag}'s release file is {publication.File}, not {file}. Nothing of it was run.");
    }
    return new(publication.Tag, publication.File, publication.Sha256);
}

PublicationRecord? PublicationOf(string version, string versionObject, TagAnnotation versionAnnotation)
{
    var tag = "published/v" + version;
    if (!HasRef(tag)) return null;
    if (versionAnnotation.Kind != TagKind.Elsewhere)
    {
        throw new GitQuestionFailed($"The tag {tag} beside a version tag that names its own release is a contradiction. Nothing of it was run.");
    }
    var pinned = TagObject(tag);
    var text = GitRead("cat-file", "tag", pinned);
    var begins = text.IndexOf("\n\n", StringComparison.Ordinal);
    var parsed = ReadPublication(begins < 0 ? string.Empty : text[(begins + 2)..], version);
    if (parsed.Problem is { } problem) throw new GitQuestionFailed($"The publication tag {tag}: {problem}. Nothing of it was run.");
    var record = parsed.Record!;
    var commit = GitRead("rev-parse", "--verify", versionObject + "^{commit}").Trim();
    if (!text.StartsWith($"object {commit}\ntype commit\ntag {tag}\n", StringComparison.Ordinal))
    {
        throw new GitQuestionFailed($"The publication tag {tag} is not on the version tag's commit {commit}. Nothing of it was run.");
    }
    if (record.VersionObject != versionObject)
    {
        throw new GitQuestionFailed($"The publication tag {tag}'s Version tag line is not the annotated version tag object here. Fetch and inspect the tags. Nothing of it was run.");
    }
    return record;
}

// SECURITY INVARIANT: a publication has exactly these lines and binds one file and lower-case hash to
// the annotated version tag object and its commit. Free words, duplicate lines and partial records refuse.
static (PublicationRecord? Record, string? Problem) ReadPublication(string text, string version)
{
    var lines = WithoutItsLineFeed(text).Split('\n');
    if (lines.Length != 6 || lines[0] != $"SwitchBoard {version}, as published" || lines[1] != string.Empty)
        return (null, "its annotation is not exactly the six publication lines");
    var file = Regex.Match(lines[2], $@"\ARelease file  (?<file>switchboard-{Regex.Escape(version)}-osx-(?:arm64|x64)\.zip)\z");
    if (!file.Success) return (null, "its release file is not this version's zip name");
    var hash = Regex.Match(lines[3], @"\ASHA-256       (?<sha>[0-9a-f]{64})\z");
    if (!hash.Success) return (null, "its SHA-256 is not sixty-four lower-case hexadecimal digits");
    var identity = Regex.Match(lines[4], @"\AVersion tag   (?<object>[0-9a-f]{40})\z");
    if (!identity.Success) return (null, "its Version tag line is not a forty-digit tag object id");
    if (lines[5] != "Recorded on a Mac from the published zip."
        && !Regex.IsMatch(lines[5], @"\APublished by the Release workflow on GitHub, run [0-9]+\.\z"))
        return (null, "its annotation does not say exactly who recorded it");
    return (new("published/v" + version, file.Groups["file"].Value, hash.Groups["sha"].Value, identity.Groups["object"].Value, text), null);
}

// A record's text as it is compared: with the one line feed at its end, or without it, it is the same record.
static string WithoutItsLineFeed(string text) => text.EndsWith('\n') ? text[..^1] : text;

static string PublicationMessage(string version, string file, string sha256, string versionObject, string recorder) =>
    $"SwitchBoard {version}, as published\n\nRelease file  {file}\nSHA-256       {sha256}\nVersion tag   {versionObject}\n{recorder}\n";

string TagObject(string tag)
{
    var pinned = GitRead("rev-parse", "--verify", $"refs/tags/{tag}").Trim();
    if (GitRead("cat-file", "-t", pinned).Trim() != "tag")
    {
        throw new GitQuestionFailed($"The tag {tag} here is not an annotated tag, so what it says cannot be read.");
    }
    return pinned;
}

TagAnnotation AnnotationAt(string pinned, string tag)
{
    var objectText = GitRead("cat-file", "tag", pinned);
    var begins = objectText.IndexOf("\n\n", StringComparison.Ordinal);
    var annotation = ReadAnnotation(begins < 0 ? string.Empty : objectText[(begins + 2)..], tag[1..]);
    return annotation.Kind != TagKind.Unreadable ? annotation
        : throw new GitQuestionFailed($"The annotation of tag {tag} cannot be read as either a release built where it was tagged or a release to be built elsewhere. Nothing is built or published from an unreadable tag.");
}

// SECURITY INVARIANT: unknown is never permission to build a version again. Except for the one fixed historical
// release above, a tag has exactly one declaration: a release file and its hash, or the whole statement that
// its release is built elsewhere. Anything else, including a damaged hash or both declarations together, is
// unreadable and is refused.
//
// A tag that names its release may say more after its two lines, as the tags of 0.2.0 and 0.2.1 do, which
// were written by hand before this tool wrote tags: what was checked, and what the release was for. Those
// are words, and nothing is read from them. They may not hold what could be taken for a declaration said
// again or said otherwise: a hash or its name in any spelling, a zip's name, or anything of an upgrade or of
// a release built elsewhere. A tag that holds one is unreadable, so that no two readers can take two things
// from it. What this tool writes into such a tag is the two lines and nothing after them.
static bool AreOnlyWords(string line) =>
    !Regex.IsMatch(line, @"(?i)sha-?\s*256|release\s+file|[0-9a-f]{64}|switchboard-\S*\.zip|upgrade\s+proven|built\s+from\s+this\s+tag|release\s+workflow");

static TagAnnotation ReadAnnotation(string text, string version)
{
    // Normalize once; classification and upgrade evidence consume these same lines.
    var normalized = text.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n');
    var lines = normalized.Split('\n');
    var files = lines.Where(line => line.StartsWith("Release file", StringComparison.Ordinal)).ToArray();
    var hashes = lines.Where(line => line.StartsWith("SHA-256", StringComparison.Ordinal)).ToArray();
    const string elsewhere = "The release of this version is built from this tag by the Release workflow on GitHub. Its SHA-256 is on the release that workflow publishes.";
    var declarations = lines.Count(line => line == elsewhere);
    var heading = $"SwitchBoard {version}";
    if (lines.FirstOrDefault() != heading || lines.Count(line => line == heading) != 1)
    {
        return new(TagKind.Unreadable, null, []);
    }

    // This exact historical version has an independently pinned zip identity. Its annotation predates this
    // schema; no text in it can authorize rebuilding or substitute another hash, and no other tag gets this.
    if (version == HistoricalRelease)
    {
        return new(TagKind.Here, HistoricalReleaseSha256, [], normalized);
    }

    if (files.Length == 1 && hashes.Length == 1 && declarations == 0
        && lines.All(line => string.IsNullOrWhiteSpace(line) || line == heading || line == files[0] || line == hashes[0] || AreOnlyWords(line))
        && Regex.IsMatch(files[0], $@"\ARelease file[ \t]+switchboard-{Regex.Escape(version)}-osx-(?:arm64|x64)\.zip[ \t]*\z")
        && Regex.Match(hashes[0], @"\ASHA-256[ \t]+(?<sha>[0-9a-fA-F]{64})[ \t]*\z") is { Success: true } hash)
    {
        return new(TagKind.Here, hash.Groups["sha"].Value.ToLowerInvariant(), [], normalized);
    }

    return declarations == 1 && files.Length == 0 && hashes.Length == 0
        && lines.All(line => string.IsNullOrWhiteSpace(line) || line == heading || line == elsewhere
            || Regex.IsMatch(line, @"\AUpgrade proven from release \S+, switchboard-\S+-osx-(?:arm64|x64)\.zip, SHA-256 [0-9a-f]{64}, where this was tagged\.\z"))
        ? new(TagKind.Elsewhere, null, [.. lines.Where(line => line.StartsWith("Upgrade proven from release ", StringComparison.Ordinal))], normalized)
        : new(TagKind.Unreadable, null, []);
}

// Whether a tag is here and has words of its own: an annotated tag, and not a bare name for a commit.
bool IsAnnotated(string tag) =>
    isGit && GitRead("cat-file", "-t", $"refs/tags/{tag}").Trim() == "tag";

// Makes an annotated tag on a commit, which says each of the paragraphs it is given, and reads it back. Nothing
// when the tag stands as asked, and otherwise why it does not, and whether it is certainly absent.
TagFailure? MakeTag(string tag, string commit, string[] says)
{
    var made = Git(["tag", "-a", tag, .. says.SelectMany(paragraph => new[] { "-m", paragraph }), commit]);
    var points = Git("rev-parse", "--verify", "-q", $"refs/tags/{tag}^{{commit}}");
    var kind = Git("cat-file", "-t", $"refs/tags/{tag}");
    if (made.ExitCode == 0 && points.ExitCode == 0 && kind.ExitCode == 0 && points.Output.Trim() == commit && kind.Output.Trim() == "tag")
    {
        return null;
    }

    // A failed read-back does not undo a tag. Only an answered list with no such ref proves it absent.
    var listed = Git("for-each-ref", "--format=%(refname)", $"refs/tags/{tag}");
    return new TagFailure($"The tag {tag} was not made as asked: {(made.Error.Trim() is { Length: > 0 } said ? said : "it does not read back as an annotated tag on the commit")}", made.ExitCode != 0 && listed.ExitCode == 0 && listed.Output.Trim().Length == 0);
}

// Why a version is not released for want of an upgrade that is proven, or nothing when each is. What is released
// has had its upgrade proven from each earlier release an installation may be upgraded from, from that release's
// own zip: the oldest that can be upgraded in place, and the newest below this version. These words find both
// zips themselves, and no named zip takes the place of either.
static string? UpgradesNotProven(List<Upgrade> upgrades) =>
    upgrades.FirstOrDefault(upgrade => upgrade.Zip is null) is { } missing
        ? $"The upgrade: {missing.Said}. A version is not released without it. Put that zip there."
        : null;

// Says, before anything is built, what each upgrade will be proven from, or that it will not be.
static void Announce(List<Upgrade> upgrades)
{
    if (upgrades.Count == 0)
    {
        Console.WriteLine($"The upgrade: {SaidOf(upgrades)}.");
    }

    foreach (var upgrade in upgrades)
    {
        Console.WriteLine(upgrade.Zip is null ? $"The upgrade: {upgrade.Said.TrimEnd('.')}." : $"The upgrade is to be {upgrade.Said}.");
    }
}

static string SaidOf(List<Upgrade> upgrades) =>
    upgrades.Count == 0
        ? $"none to prove: this is release {Layout.OldestUpgradable}'s own number, the oldest that can be upgraded in place"
        : string.Join('\n', upgrades.Select(upgrade => upgrade.Said));

static List<ReleaseZip> ZipsOf(List<Upgrade> upgrades) =>
    [.. upgrades.Where(upgrade => upgrade.Zip is not null).Select(upgrade => new ReleaseZip(upgrade.Zip!, upgrade.Sha256!))];

// The lines of a tag that say an upgrade was proven where the tag was made: what 'release --elsewhere' writes
// for each upgrade it has proven, and nothing else writes.
List<string> UpgradeLinesOf(string tag) => [.. AnnotationOf(tag).Upgrades];

// The line of a tag that says the upgrade from one earlier release was proven where the tag was made, or nothing.
string? UpgradeProvenAtTheTag(string tag, string from, string runtime) =>
    UpgradeLinesOf(tag).FirstOrDefault(line => line.StartsWith($"Upgrade proven from release {from}, switchboard-{from}-{runtime}.zip, SHA-256 ", StringComparison.Ordinal));

// This version's section of the release notes, as a release has it: filled in, from the line after the heading
// that is the version's to the next heading of a release. Nothing, and why, when there is no such section.
(string? Section, string? Problem) NotesOf(string version)
{
    if (!File.Exists(notesFile) || Filled(File.ReadAllText(notesFile), version, $"switchboard-{version}-{thisMac}") is not { Text: { } notes })
    {
        return (null, "release/documents/RELEASE-NOTES.md is not there, or holds a word between @ signs that the release tool does not know.");
    }

    var lines = notes.Split('\n');
    var from = Array.IndexOf(lines, $"## {version}");
    if (from < 0)
    {
        return (null, $"The release notes have no section for version {version}: no line reads '## {version}', written out or as '## @VERSION@'.");
    }

    var to = Array.FindIndex(lines, from + 1, line => line.StartsWith("## ", StringComparison.Ordinal));
    return (string.Join('\n', lines[(from + 1)..(to < 0 ? lines.Length : to)]).Trim('\n', ' '), null);
}

static string FirstLine(string text) =>
    text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).FirstOrDefault() ?? "it said nothing";

// Fetches what is at an address over HTTPS, following where it is sent on to only while that is HTTPS too, and
// reading no more than a bound.
static async Task<byte[]> FetchAsync(HttpClient client, Uri address, int most, CancellationToken deadline)
{
    for (var sentOn = 0; sentOn <= 5; sentOn++)
    {
        if (address.Scheme != Uri.UriSchemeHttps)
        {
            throw new InvalidDataException($"It was sent on to {address.Scheme}://{address.Host}, which is not HTTPS.");
        }

        using var answer = await client.GetAsync(address, HttpCompletionOption.ResponseHeadersRead, deadline);
        if ((int)answer.StatusCode is 301 or 302 or 303 or 307 or 308 && answer.Headers.Location is { } next)
        {
            address = next.IsAbsoluteUri ? next : new Uri(address, next);
            continue;
        }

        if (!answer.IsSuccessStatusCode)
        {
            throw new InvalidDataException($"{address.Host} answered {(int)answer.StatusCode}.");
        }

        if (answer.Content.Headers.ContentLength > most)
        {
            throw new InvalidDataException($"It is {answer.Content.Headers.ContentLength} bytes, and no more than {most} are read.");
        }

        await using var body = await answer.Content.ReadAsStreamAsync(deadline);
        using var kept = new MemoryStream();
        var buffer = new byte[81920];
        while (await body.ReadAsync(buffer, deadline) is var read and > 0)
        {
            if (kept.Length + read > most)
            {
                throw new InvalidDataException($"More than {most} bytes were sent, and no more than that are read.");
            }

            kept.Write(buffer, 0, read);
        }

        return kept.ToArray();
    }

    throw new InvalidDataException("It was sent on more than five times.");
}

// Why the two release notes do not let a version be released yet, or nothing when they do. The public notes ship
// in every release and are for whoever uses SwitchBoard: they begin with what is being built, under a heading
// the tool fills in, and below that they have versions only, never an alpha, a beta, or a dev build. The private
// notes have a section for every release there has been, and a version has its section there, saying something,
// before its release is made.
string? NotesNotReady(string version)
{
    var headings = File.Exists(notesFile) ? File.ReadLines(notesFile).Where(line => line.StartsWith("## ", StringComparison.Ordinal)).Select(line => line[3..]).ToList() : [];
    static bool IsAVersionItself(string name) => ReleaseOrder.Place(name) is { Stage: ReleaseStage.Version, DevTime: null };

    if (headings.Count == 0 || (headings[0] != "@VERSION@" && headings[0] != version))
    {
        return $"The release notes do not begin with version {version}: their first heading is {(headings.Count == 0 ? "missing" : $"'## {headings[0]}'")}. Open a heading for this version in release/documents/RELEASE-NOTES.md, as '## @VERSION@'.";
    }

    if (headings.Skip(headings[0] == "@VERSION@" ? 1 : 0).FirstOrDefault(heading => !IsAVersionItself(heading)) is { } stray)
    {
        return $"The public release notes, release/documents/RELEASE-NOTES.md, have the heading '## {stray}', which is not a version itself. They hold versions only, and what is being built under '## @VERSION@': an alpha, a beta, or a dev build has no heading of its own there.";
    }

    var lines = File.Exists(privateNotesFile) ? File.ReadAllLines(privateNotesFile) : [];
    var from = Array.IndexOf(lines, $"## {version}");
    if (from < 0)
    {
        return $"The private release notes, release/RELEASE-NOTES-PRIVATE.md, have no section for version {version}. Every release there is has one, '## {version}', written before the release is made.";
    }

    var to = Array.FindIndex(lines, from + 1, line => line.StartsWith("## ", StringComparison.Ordinal));
    return lines[(from + 1)..(to < 0 ? lines.Length : to)].All(string.IsNullOrWhiteSpace)
        ? $"The section for version {version} in the private release notes, release/RELEASE-NOTES-PRIVATE.md, says nothing."
        : null;
}

// The first heading of a release in the release notes, as it is written there, or nothing when there is none.
string? NotesHeading() =>
    File.Exists(notesFile) ? File.ReadLines(notesFile).FirstOrDefault(line => line.StartsWith("## ", StringComparison.Ordinal)) : null;

// SECURITY INVARIANT: nothing of a zip named with --from is read before its copy has been held to a hash.
// Which release it is comes from its file's name alone, a release's name exactly: switchboard-<version>-osx-arm64.zip
// or switchboard-<version>-osx-x64.zip, of a version and no dev build. The tag of that version names the
// hash, and what the zip says of itself is read only from the copy that matched it, in SnapshotUpgrades.
// 'record' reads the same name. It has no hash to hold its zip to, and reads the manifest of its private copy.
static string? VersionNamedBy(string zip) =>
    Regex.Match(Path.GetFileName(zip), @"\Aswitchboard-(?<version>.+)-osx-(?:arm64|x64)\.zip\z") is { Success: true } named
        && ReleaseOrder.Place(named.Groups["version"].Value) is { DevTime: null } ? named.Groups["version"].Value : null;

static string NotNamedAsARelease(string zip) =>
    $"The earlier zip {zip} is not named as a release is, switchboard-<version>-osx-arm64.zip or switchboard-<version>-osx-x64.zip, so which release it is cannot be told. Nothing of it was read or run.";

// The version the release in a zip says it is, in its manifest, or nothing when that cannot be read. 'record'
// asks it of its own private copy, to hold the zip's name to what the zip says.
static string? VersionIn(string zip)
{
    var manifest = Capture("/private/tmp", "/usr/bin/unzip", "-p", Path.GetFullPath(zip), $"{Path.GetFileNameWithoutExtension(zip)}/{ReleaseManifest.FileName}");
    try
    {
        var version = manifest.ExitCode == 0 ? ReleaseManifest.Parse(System.Text.Encoding.UTF8.GetBytes(manifest.Output)).Version : null;
        return version is not null && ReleaseOrder.Place(version) is not null ? version : null;
    }
    catch (Exception unreadable) when (unreadable is JsonException or InvalidDataException)
    {
        return null;
    }
}

// The tags that name a version, in the order Git lists them, or nothing where this is not a Git repository.
List<string>? Tags() =>
    isGit ? [.. GitRead("tag", "--list", "v*").Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(tag => tag.Trim())] : null;

// Git, asked about this repository and no other, and told to take no lock it could do without, so that asking
// writes nothing.
(int ExitCode, string Output, string Error) Git(params string[] arguments) =>
    Capture(repository, "git", ["--no-optional-locks", .. arguments]);

// A question a word relies on has to have been answered. A failed status is not a clean tree, and a failed
// list is not the absence of a tag. Missing refs are handled by the callers that explicitly ask about absence.
string GitRead(params string[] arguments)
{
    var answer = Git(arguments);
    return answer.ExitCode == 0 ? answer.Output
        : throw new GitQuestionFailed($"Git could not answer 'git {string.Join(' ', arguments)}' (exit {answer.ExitCode}): {FirstLine(answer.Error)}.", "Its state is not known, so this word stops.");
}

string? CopyCommit(string commit, string work)
{
    var source = Directory.CreateDirectory(Path.Combine(work, "commit")).FullName;
    var archive = Path.Combine(work, "commit.tar");
    if (Git("archive", "--format=tar", "-o", archive, commit).ExitCode != 0 || Run(work, "/usr/bin/tar", "-xf", archive, "-C", source) != 0)
    {
        Refuse("The commit could not be copied out of Git. Nothing was built from it.");
        return null;
    }

    Console.WriteLine($"Building from commit {commit}, copied out of Git into {source}.");
    return source;
}

// SECURITY INVARIANT: nothing of an earlier release is run before its snapshot has been held to its own
// manifest, its expected version, and its release hash (the historical hash is pinned in this tool). What is run and what a tag names is this
// copy alone: replacing the original during a build cannot change the evidence.
List<Upgrade>? SnapshotUpgrades(List<Upgrade> upgrades, string work)
{
    var snapshots = new List<Upgrade>();
    foreach (var upgrade in upgrades)
    {
        if (upgrade.Zip is null)
        {
            snapshots.Add(upgrade);
            continue;
        }

        var directory = Directory.CreateDirectory(Path.Combine(work, "baselines", snapshots.Count.ToString(CultureInfo.InvariantCulture))).FullName;
        var zip = Path.Combine(directory, Path.GetFileName(upgrade.Zip));
        File.Copy(upgrade.Zip, zip);
        var sha256 = Sha256Of(zip);
        var tag = "v" + upgrade.From;
        var record = ReleaseHash(upgrade.From, Path.GetFileName(zip));
        var named = record?.Sha256;
        if (named is null)
        {
            Refuse($"The earlier release {upgrade.From} has no release hash that can be read from tag {tag}. Nothing of it was run.");
            return null;
        }
        if (named != sha256)
        {
            Refuse($"The earlier release {upgrade.From} is not the zip its tag {record!.Tag} names: SHA-256 {sha256}, expected {named}. Nothing of it was run.");
            return null;
        }
        Console.WriteLine($"The earlier zip matches tag {record!.Tag}: SHA-256 {sha256}.");

        var unpacked = Path.Combine(directory, "unzipped");
        var folder = Path.Combine(unpacked, Path.GetFileNameWithoutExtension(zip));
        if (Run(work, "/usr/bin/unzip", "-q", zip, "-d", unpacked) != 0
            || new DirectoryReleaseSource(new MacSystem(), folder) is var source
                && (source.Verify().Count > 0 || source.Manifest?.Version != upgrade.From || ReleaseOrder.Place(upgrade.From) is null))
        {
            Refuse($"The earlier zip {Path.GetFileName(zip)} is not release {upgrade.From} matching its own manifest. Nothing of it was run.");
            return null;
        }

        snapshots.Add(upgrade with { Zip = zip, Sha256 = sha256 });
    }

    return snapshots;
}

// ---- building -------------------------------------------------------------------------------------------------

// Builds a release from the source in a directory: the folder, with its manifest, and the zip of it, both in
// the directory it is given to work in. Nothing, after saying what failed, when it could not be built.
Built? BuildRelease(string source, string version, string runtime, string work)
{
    var name = $"switchboard-{version}-{runtime}";
    var folder = Path.Combine(work, name);
    if (!PublishPrograms(source, folder, runtime, version))
    {
        return null;
    }

    // The dashboard is built from exactly the packages its lock file records, with no install script run, and
    // its own checks have to pass first: types, lint, tests, and a build that fails on any warning.
    Console.WriteLine("Building the dashboard...");
    var dashboard = Path.Combine(source, "dashboard");
    if (Run(dashboard, "npm", "ci", "--silent") != 0 || Run(dashboard, "npm", "run", "--silent", "check") != 0)
    {
        Console.Error.WriteLine("Building the dashboard failed.");
        return null;
    }

    CopyDirectory(Path.Combine(dashboard, "dist"), Path.Combine(folder, "dashboard"));
    RemoveWhatIsNotInstalled(folder);

    if (!WriteDocuments(source, folder, version, name))
    {
        return null;
    }

    var manifest = ReleaseManifest.Describe(version, folder, IsExecutable);
    File.WriteAllBytes(Path.Combine(folder, ReleaseManifest.FileName), manifest.ToJson());

    // Read back the way the installer will read it.
    var problems = new DirectoryReleaseSource(new MacSystem(), folder).Verify();
    if (problems.Count > 0)
    {
        Console.Error.WriteLine("The release does not verify against its own manifest: " + string.Join(" ", problems));
        return null;
    }

    // Zipped with the system's own tool, which keeps the permission that makes a program runnable and, with -X,
    // nothing else the file system attaches to a file.
    var zipped = Path.Combine(work, name + ".zip");
    if (Run(work, "/usr/bin/zip", "-r", "-X", "-q", zipped, name, "-x", "*.DS_Store") != 0)
    {
        Console.Error.WriteLine("The zip could not be written.");
        return null;
    }

    return new Built(name, folder, zipped, manifest, Sha256Of(zipped));
}

// Where the documents a release carries are, in the source in a directory.
static string DocumentsOf(string source) => Path.Combine(source, "release", "documents");

// The documents a first-time user reads sit at the top of the folder, with the version and the name of what
// is being built filled in so that every command in them can be copied as it stands. They are in every build
// this tool makes: a version's release, a dev build, and the programs published to try by hand, each
// under that build's own name.
static bool WriteDocuments(string source, string folder, string version, string name)
{
    foreach (var document in Directory.EnumerateFiles(DocumentsOf(source), "*.md"))
    {
        var (text, leftover) = Filled(File.ReadAllText(document), version, name);
        if (text is null)
        {
            Console.Error.WriteLine($"{Path.GetFileName(document)} contains a word the release tool does not know: {leftover}.");
            return false;
        }

        File.WriteAllText(Path.Combine(folder, Path.GetFileName(document)), text);
    }

    return true;
}

// A document with the version and the name of what is being built filled in, or, when a word between @ signs
// is left that this tool does not know, no text and that word.
static (string? Text, string? Leftover) Filled(string document, string version, string name)
{
    var text = document
        .Replace("@VERSION@", version, StringComparison.Ordinal)
        .Replace("@RELEASE@", name, StringComparison.Ordinal);
    return Regex.Match(text, "@[A-Z_]+@") is { Success: true } leftover ? (null, leftover.Value) : (text, null);
}

// Publishes the four programs from the source in a directory into a folder, each into its part, under the name
// it is given. This is the one way a program is published, for a release and for trying by hand alike.
bool PublishPrograms(string source, string folder, string runtime, string named)
{
    // SECURITY INVARIANT: a release is built from exactly the package graph the lock files record. The restore
    // runs once, in locked mode, and fails if any lock file is out of date; nothing is restored again after it.
    Console.WriteLine("Restoring from the lock files...");
    if (Run(source, "dotnet", "restore", "SwitchBoard.slnx", "--nologo", "--verbosity", "quiet", "-p:RestoreLockedMode=true") != 0)
    {
        Console.Error.WriteLine("The locked restore failed. Run 'dotnet restore' and review the changed lock files.");
        return false;
    }

    var programs = Programs(source);

    // SECURITY INVARIANT: everything a release is built from is pinned. The packages are in the lock files. The
    // packs the SDK fetches for a named kind of Mac are not: it asks for each at one exact version, outside
    // any lock file, and a native program has the runtime from one of them compiled into it. Their hashes are
    // recorded in tools/release-inputs.json, and no release is built from a pack that is not there or differs.
    var unpinned = UnpinnedInputs(source, programs.Select(program => program.Project));
    if (unpinned.Count > 0)
    {
        Console.Error.WriteLine("The release would be built from something that is not pinned:");
        foreach (var problem in unpinned)
        {
            Console.Error.WriteLine("  " + problem);
        }

        Console.Error.WriteLine("Check each hash against the one nuget.org publishes for that package, then record it in tools/release-inputs.json.");
        return false;
    }

    // Each program is published as one executable, and none needs a .NET runtime on the Mac. A native one has
    // the part of .NET it uses compiled into it, and is said to be native by its own project file. One that
    // cannot be native is published self-contained: the whole runtime is inside its file, and its code is
    // compiled ahead of time, ReadyToRun, which its own project file says as well, because the restore has to
    // fetch the compiler for it. Nothing in a release is started through "dotnet".
    //
    // A self-contained program is not trimmed. Trimming it reports warnings that are not this repository's to
    // fix: Entity Framework Core says of itself that it is not compatible with trimming, and other libraries
    // the programs use do as well. A warning is an error here, and none is switched off. So the programs keep
    // the whole runtime, and are the size that comes with it.
    foreach (var (project, part, native) in programs)
    {
        Console.WriteLine($"Publishing {Path.GetFileName(project)}{(native ? " as native code" : " with the runtime inside it")}...");
        string[] how = native ? [] : ["--self-contained", "true", "-p:PublishSingleFile=true", "-p:PublishReadyToRun=true", "-p:EnableSingleFileAnalyzer=false"];
        if (Run(
            source,
            "dotnet",
            [
                "publish", project, "--configuration", "Release", "--runtime", runtime, .. how,
                "--no-restore", "--output", Path.Combine(folder, part), "--nologo", "--verbosity", "quiet",
                "-p:DebugType=none", "-p:DebugSymbols=false", "-p:GenerateDocumentationFile=false",
                "-p:SatelliteResourceLanguages=en", $"-p:InformationalVersion={named}",
            ]) != 0)
        {
            Console.Error.WriteLine($"Publishing {Path.GetFileName(project)} failed.");
            return false;
        }
    }

    // A native program's symbols are written beside it, in a folder of their own. A release carries programs,
    // not what is needed to debug them.
    foreach (var symbols in Directory.EnumerateDirectories(folder, "*.dSYM", SearchOption.AllDirectories).ToList())
    {
        Directory.Delete(symbols, recursive: true);
    }

    // The linker signs a native program for Apple silicon as it writes it, and leaves one for an Intel Mac
    // unsigned. The programs for the .NET runtime are signed by the SDK either way, so every program in a
    // release carries the same kind of signature: one that names no one and holds the program to its own content.
    foreach (var (_, part, native) in programs.Where(program => program.Native))
    {
        foreach (var program in Directory.EnumerateFiles(Path.Combine(folder, part)).Where(file => IsExecutable(Path.GetRelativePath(folder, file))))
        {
            if (Run(folder, "/usr/bin/codesign", "--verify", "--strict", program) != 0 && Run(folder, "/usr/bin/codesign", "--sign", "-", program) != 0)
            {
                Console.Error.WriteLine($"{Path.GetRelativePath(folder, program)} could not be signed.");
                return false;
            }
        }
    }

    return true;
}

// The four programs of a release: the project of each, the part of the release it is, and whether it is native.
// A program is native when its own project file says so. Nothing here decides it a second time.
static (string Project, string Part, bool Native)[] Programs(string source) =>
[
    .. new[]
    {
        (Project: Path.Combine("src", "executables-rootful", "SwitchBoard.Installer"), Part: "installer"),
        (Project: Path.Combine("src", "executables", "SwitchBoard.Daemon"), Part: "daemon"),
        (Project: Path.Combine("src", "executables", "SwitchBoard.Cli"), Part: "cli"),
        (Project: Path.Combine("src", "executables", "SwitchBoard.WebGateway"), Part: "web"),
    }.Select(program => (program.Project, program.Part, Native: File
        .ReadAllText(Path.Combine(source, program.Project, Path.GetFileName(program.Project) + ".csproj"))
        .Contains("<PublishAot>true</PublishAot>", StringComparison.Ordinal))),
];

// What does not belong in an installed system: a developer's settings, a file for a web server this never
// runs behind, the index of static assets that only a development host reads, and Finder's own notes.
static void RemoveWhatIsNotInstalled(string folder)
{
    foreach (var unwanted in new[] { "appsettings.Development.json", "web.config", "*.staticwebassets.endpoints.json", ".DS_Store" }
        .SelectMany(pattern => Directory.EnumerateFiles(folder, pattern, SearchOption.AllDirectories))
        .ToList())
    {
        File.Delete(unwanted);
    }
}

// What the SDK fetches at an exact version outside the lock files, for the projects a release publishes, held
// against the hashes recorded for them. Returns what is not recorded, differs, or was not fetched.
static List<string> UnpinnedInputs(string source, IEnumerable<string> projects)
{
    var recorded = RecordedInputs(source);
    var problems = new List<string>();
    foreach (var (key, hash) in FetchedInputs(source, projects))
    {
        if (hash is null)
        {
            problems.Add($"{key} was not fetched by the restore.");
        }
        else if (!recorded.TryGetValue(key, out var expected))
        {
            problems.Add($"{key} is not recorded. What was fetched has the hash {hash}");
        }
        else if (hash != expected)
        {
            problems.Add($"{key} was fetched with the hash {hash}, and the hash recorded for it is {expected}");
        }
    }

    return problems;
}

// The hash recorded for each of those packs, by its name and version.
static Dictionary<string, string?> RecordedInputs(string source)
{
    using var record = JsonDocument.Parse(File.ReadAllText(Path.Combine(source, "tools", "release-inputs.json")));
    return record.RootElement.EnumerateObject().ToDictionary(entry => entry.Name, entry => entry.Value.GetString(), StringComparer.Ordinal);
}

// Each of those packs once, by its name and version, as the last restore of each project says it, with the hash
// of what was fetched, or with none when it was not fetched.
static List<(string Key, string? Hash)> FetchedInputs(string source, IEnumerable<string> projects)
{
    var fetched = new List<(string Key, string? Hash)>();
    foreach (var project in projects)
    {
        using var assets = JsonDocument.Parse(File.ReadAllText(Path.Combine(source, project, "obj", "project.assets.json")));
        var packages = assets.RootElement.GetProperty("packageFolders").EnumerateObject().First().Name;
        foreach (var framework in assets.RootElement.GetProperty("project").GetProperty("frameworks").EnumerateObject())
        {
            if (!framework.Value.TryGetProperty("downloadDependencies", out var downloads))
            {
                continue;
            }

            foreach (var download in downloads.EnumerateArray())
            {
                // The version is written as a range with one member: "[10.0.12, 10.0.12]".
                var id = download.GetProperty("name").GetString()!;
                var version = download.GetProperty("version").GetString()!.Trim('[', ']').Split(',')[0].Trim();
                var hashFile = Path.Combine(packages, id.ToLowerInvariant(), version, $"{id.ToLowerInvariant()}.{version}.nupkg.sha512");
                fetched.Add(($"{id}/{version}", File.Exists(hashFile) ? File.ReadAllText(hashFile).Trim() : null));
            }
        }
    }

    return [.. fetched.Distinct()];
}

// The programs and the native libraries they load are files that can be run. Nothing else is.
static bool IsExecutable(string path) =>
    path is Layout.InstallerProgram or Layout.DaemonProgram or Layout.CliProgram or Layout.WebProgram || path.EndsWith(".dylib", StringComparison.Ordinal);

// A directory of this tool's own to build in, which no other account can enter, under /private/tmp: the real
// directory, because on a Mac /tmp is a link to it. Whoever asks for it deletes it.
static string Scratch() => WithNoLinkOnTheWay(ReleaseFiles.Scratch("sbr."));

static string Sha256Of(string file)
{
    using var content = File.OpenRead(file);
    return Convert.ToHexStringLower(SHA256.HashData(content));
}

// A word of a command as a shell takes it: as it stands when nothing in it means anything to a shell.
static string Quoted(string word, bool always = false) =>
    !always && word.Length > 0 && word.All(character => char.IsAsciiLetterOrDigit(character) || character is '/' or '.' or '-' or '_' or ':' or '+' or '=' or ',')
        ? word
        : "'" + word.Replace("'", "'\\''", StringComparison.Ordinal) + "'";

static string? FindOnPath(string program) =>
    (Environment.GetEnvironmentVariable("PATH") ?? string.Empty).Split(':', StringSplitOptions.RemoveEmptyEntries)
        .Select(directory => Path.Combine(directory, program))
        .FirstOrDefault(File.Exists);

static void CopyDirectory(string from, string to)
{
    foreach (var file in Directory.EnumerateFiles(from, "*", SearchOption.AllDirectories))
    {
        var target = Path.Combine(to, Path.GetRelativePath(from, file));
        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
        File.Copy(file, target);
    }
}

// A release is the same recipe wherever it is built. A build runner sets CI, and the repository's build takes
// that for a continuous-integration build, which maps paths and restores in its own way: so nothing this tool
// starts is told of it. What a release needs of that, the locked restore and the path map, it asks for itself.
static ProcessStartInfo WithoutTheRunnersWord(ProcessStartInfo start) =>
    ReleaseChildren.Prepare(start, forGitHub: Path.GetFileName(start.FileName) == "gh");

// Runs a program and lets it write where this writes.
static int Run(string workingDirectory, string program, params string[] arguments)
{
    var start = WithoutTheRunnersWord(new ProcessStartInfo(program) { WorkingDirectory = workingDirectory, UseShellExecute = false });
    foreach (var argument in arguments)
    {
        start.ArgumentList.Add(argument);
    }

    using var process = Process.Start(start) ?? throw new InvalidOperationException($"{program} could not be started.");
    ReleaseChildren.Wait(process);
    return process.ExitCode;
}

// Runs a program and keeps what it wrote, and what it wrote of errors apart.
static (int ExitCode, string Output, string Error) Capture(string workingDirectory, string program, params string[] arguments)
{
    var start = WithoutTheRunnersWord(new ProcessStartInfo(program) { WorkingDirectory = workingDirectory, UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true });
    foreach (var argument in arguments)
    {
        start.ArgumentList.Add(argument);
    }

    using var process = Process.Start(start) ?? throw new InvalidOperationException($"{program} could not be started.");
    return ReleaseChildren.Capture(process);
}

// Asset bytes get twelve minutes, still within the publication's twenty-minute budget.
static (int ExitCode, string Output, string Error) CaptureUpload(string workingDirectory, string program, params string[] arguments)
{
    var start = WithoutTheRunnersWord(new ProcessStartInfo(program) { WorkingDirectory = workingDirectory, UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true });
    foreach (var argument in arguments) start.ArgumentList.Add(argument);
    using var process = Process.Start(start) ?? throw new InvalidOperationException($"{program} could not be started.");
    return ReleaseChildren.Capture(process, upload: true);
}

/// <summary>What a word was given: the one thing that is no option, where it takes one, and each option under its name.</summary>
sealed record Asked(string? Thing, IReadOnlyDictionary<string, string?> Options)
{
    public bool Has(string option) => Options.ContainsKey(option);

    public string? Value(string option) => Options.GetValueOrDefault(option);
}

/// <summary>A release that is kept: its zip, and the version and the kind of Mac its name says.</summary>
sealed record Kept(string File, string Version, string Runtime);

/// <summary>
/// An upgrade to prove: the earlier release it is from, by its version, that release's zip where it is at hand,
/// and what to say of it.
/// </summary>
sealed record Upgrade(string From, string? Zip, string Said, string? Sha256 = null);

/// <summary>A release as it was built: its name, its folder, its zip, and its manifest.</summary>
sealed record Built(string Name, string Folder, string Zip, ReleaseManifest Manifest, string Sha256);

/// <summary>The three things an annotation can say about a version's release.</summary>
enum TagKind
{
    Unreadable,
    Here,
    Elsewhere,
}
sealed record TagAnnotation(TagKind Kind, string? Sha256, IReadOnlyList<string> Upgrades, string Text = "");
sealed record TagFailure(string Why, bool CertainlyAbsent);
sealed record ReleaseHashRecord(string Tag, string File, string Sha256);
sealed record PublicationRecord(string Tag, string File, string Sha256, string VersionObject, string Text);
sealed record GitHubPublicationQuestion(bool Known, bool Absent, string? Object);

/// <summary>
/// A question that was not answered: Git's, or what a tag says. Why is what was met. A word that stops on it
/// says the whole, with what follows from it; 'status', which goes on, says why alone.
/// </summary>
sealed class GitQuestionFailed(string why, string? so = null) : Exception(so is null ? why : $"{why} {so}")
{
    public string Why => why;
}
