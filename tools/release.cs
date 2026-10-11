#!/usr/bin/env dotnet
#:project ../src/executables-rootful/SwitchBoard.Installer/SwitchBoard.Installer.csproj
#:project ../src/foundation/SwitchBoard.Transport/SwitchBoard.Transport.csproj
#:property RestorePackagesWithLockFile=false
#:include release/verification.cs

// The release tool: a version's whole life, from the name it is given to the tag that closes it.
//
//   dotnet run --file tools/release.cs -- <word> [options]
//
//   status     says what the tree says: the version, the notes, what is kept, the tags, Git. Changes nothing.
//   set        writes the version being worked on into VERSION, the one place it is written.
//   build      publishes the four programs as a release has them, with its documents, to try by hand. Not a release.
//   bundle     builds the release of that version and verifies it. A check, thrown away. With --keep, and only
//              from the version's own tag, it is the version's release: that is the word GitHub's runner runs.
//   adhoc      builds, verifies, and keeps an ad-hoc release of the tree as it is, named by its time of building.
//   verify     proves a release by installing it into a sandbox and using it: release/verification.cs.
//   tag        builds the commit and verifies it, and prints the command that tags it; with --write it makes
//              the tag. Pushing the tag is the owner's, and is the go-ahead: GitHub builds the release from it.
//   upgrades-from, notes
//              two words for the workflow that publishes: the version an upgrade is proven from, and this
//              version's section of the release notes. Each prints that and nothing else.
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
//   - The version is written once, in VERSION, and is a name the installer accepts and can place in the order of
//     releases. Both are asked of the installer's own code. It is not lower than a tag or a kept release, and it
//     is not one that is already tagged or kept.
//   - A version's release is the one GitHub builds from the version's tag, and publishes. So a release is kept
//     under a version's name only when it is built from that tag: the tag is there, it is on the commit that
//     is checked out, and the tree has no change. Nothing built otherwise is kept under a version's name.
//   - A version names one build for good. Nothing here overwrites a kept release, and no option does.
//   - A release that does not pass verification is not kept, and no option leaves verification out for one that is.
//   - An upgrade is proven from the oldest release that can be upgraded in place, from its own zip as it was kept.
//     When that zip is not there, the upgrade is not proven: a check says so and goes on, and nothing is kept
//     under a version's name.
//   - An ad-hoc release is not a version's release. Its name says so and is its time of building, it is kept
//     apart, and it is never tagged.
//   - A tag is made only after its commit, copied out of Git and nothing else, has been built as a release and
//     has passed verification. Nothing is ever pushed, and nothing here talks to GitHub.
//
// It only builds and verifies. Nothing is installed, nothing needs root, and nothing is kept outside local/,
// which Git ignores. What it builds on the way is in a directory of its own under /private/tmp, which it deletes.
//
// It leaves with 0 when the word was done, 1 when a check failed or it refused, and 2 when it was asked wrongly.

using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using SwitchBoard.Installer;
using SwitchBoard.Installer.Hosting;
using SwitchBoard.Installer.Release;

const string Usage = """
    Usage: dotnet run --file tools/release.cs -- <word> [options]

      status
          What the tree says: the version, the release notes' heading, the releases kept, the tags, Git, the
          release inputs, and the oldest release that can be upgraded. Changes nothing.
      set <version>
          Writes VERSION, after checking the name against the installer's rules, the tags, and what is kept.
      build [--output <directory>]
          Publishes the four programs for this Mac as a release has them, with the documents beside them,
          to try by hand, into local/try, which is emptied first. Not a release: no manifest and no zip, and
          the programs and the documents name it <version>-try.
      bundle [--keep] [--from <zip>] [--engine-binary <file>] [--runtime osx-arm64|osx-x64] [--no-verify]
          Builds the release of the version in VERSION and verifies it. Without --keep it is a check: built
          under /private/tmp, verified, and deleted. --no-verify only builds, and is for a check alone.
          With --keep it is the version's release, kept in local/releases: that is the build GitHub makes
          from the version's tag, and it is refused anywhere but on the tag's own commit, with no change in
          the tree and its upgrade proven. Nothing built here is otherwise kept under a version's name.
      adhoc [--from <zip>] [--engine-binary <file>]
          Builds, verifies, and keeps an ad-hoc release of the tree as it is now, in local/releases/adhoc,
          named <version>-adhoc.<its time of building, in UTC>.
      verify <zip> [--from <earlier zip>] [--engine-binary <file>]
          Proves a release by installing it into a sandbox and using it.
      tag [--write] [--from <zip>] [--engine-binary <file>]
          Builds the commit, copied out of Git, as a release and verifies it, and prints the command that
          tags it. With --write it makes the tag. It never pushes: pushing the tag is the owner's, and is
          the go-ahead for GitHub to build the version's release from it.
      upgrades-from
          Prints the version an upgrade is proven from, or nothing when this version is that one.
      notes
          Prints this version's section of the release notes, filled in as a release fills it in.

    --from names the zip of an earlier release, to upgrade from. Without it, bundle, adhoc, and tag use the kept
    zip of the oldest release that can be upgraded in place. --engine-binary names the engine a release is verified
    against; without it, the mihomo on the path.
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

// Releases are kept in the private, Git-ignored store beside the records that describe them, and the ad-hoc
// ones apart from the versions' own.
var kept = Path.Combine(repository, "local", "releases");
var keptAdhoc = Path.Combine(kept, "adhoc");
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

return args[0] switch
{
    "status" => Taking(null, [], []) is { } ? Status() : 2,
    "set" => Taking("the version", [], []) is { } asked ? Set(asked.Thing!) : 2,
    "build" => Taking(null, [], ["--output"]) is { } asked ? Build(asked.Value("--output")) : 2,
    "bundle" => Taking(null, ["--keep", "--no-verify"], ["--from", "--engine-binary", "--runtime"]) is { } asked ? await Bundle(asked) : 2,
    "adhoc" => Taking(null, [], ["--from", "--engine-binary"]) is { } asked ? await Adhoc(asked) : 2,
    "verify" => Taking("the release zip to verify", [], ["--from", "--engine-binary"]) is { } asked ? await Verify(asked) : 2,
    "tag" => Taking(null, ["--write"], ["--from", "--engine-binary"]) is { } asked ? await Tag(asked) : 2,
    "upgrades-from" => Taking(null, [], []) is { } ? UpgradesFrom() : 2,
    "notes" => Taking(null, [], []) is { } ? Notes() : 2,
    _ => Misuse($"'{args[0]}' is not a word this tool has."),
};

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

    var (releases, adhocs) = (KeptIn(kept), KeptIn(keptAdhoc));
    // A version's release is the one GitHub builds from its tag. What is kept here under a version's name is an
    // earlier release to prove an upgrade from, or what 'bundle --keep' built from a tag on this Mac.
    Say("Kept here", releases.Count == 0 ? "no version's release, in local/releases" : string.Join('\n', releases.Select(release => Path.GetFileName(release.File))));
    Say("Ad-hoc releases", adhocs.Count == 0 ? "none in local/releases/adhoc" : string.Join('\n', adhocs.Select(release => Path.GetFileName(release.File))));

    var tags = Tags();
    Say("Tags", tags is null ? "not a Git repository" : tags.Count == 0 ? "none named v*" : string.Join(' ', tags));
    if (version is not null)
    {
        var ofIt = releases.Where(release => release.Version == version).Select(release => Path.GetFileName(release.File)).ToList();
        var here = tags is null ? null : Git("rev-parse", "--verify", "-q", "HEAD").Output.Trim();
        var onCommit = tags is not null && tags.Contains("v" + version) ? Git("rev-parse", "--verify", "-q", $"refs/tags/v{version}^{{commit}}").Output.Trim() : null;
        Say("This version", string.Join('\n',
            tags is null ? "tags cannot be told: not a Git repository"
                : onCommit is null ? "not tagged. 'tag --write' tags it, and GitHub builds its release once the owner has pushed the tag"
                : onCommit == here ? $"tagged, as v{version}, on this commit. Its release is the one GitHub builds from that tag"
                : $"tagged, as v{version}, on commit {onCommit}, which is not this one. Its release is the one GitHub builds from that tag",
            ofIt.Count == 0 ? "no release of it is kept here"
                : (onCommit is null ? "kept here, though it has no tag, which 'bundle --keep' does not do: " : "kept here: ") + string.Join(", ", ofIt)));
    }

    if (!isGit)
    {
        Say("Git", "not a Git repository");
    }
    else
    {
        var branch = Git("symbolic-ref", "--short", "-q", "HEAD");
        var commit = Git("rev-parse", "--verify", "-q", "HEAD");
        var changes = Git("status", "--porcelain").Output.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Say("Git", string.Join('\n',
            $"branch {(branch.ExitCode == 0 ? branch.Output.Trim() : "none: HEAD is not on one")}",
            $"commit {(commit.ExitCode == 0 ? commit.Output.Trim() : "none yet")}",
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

// ---- set ------------------------------------------------------------------------------------------------------

// Writes the version being worked on, after checking it: against the installer's own rules for a name, against
// what is tagged, and against what is kept.
int Set(string version)
{
    if (NotAVersion(version) is { } why)
    {
        return Refuse($"'{version}' cannot be the version. {why}");
    }

    var tags = Tags();
    var (releases, adhocs) = (KeptIn(kept), KeptIn(keptAdhoc));

    // A version names one build for good: one that is tagged or kept has been named already.
    if (tags?.Contains("v" + version) == true)
    {
        return Refuse($"Version {version} is already tagged, as v{version}. A version names one build for good: what comes next is a new version.");
    }

    if (releases.FirstOrDefault(release => release.Version == version) is { } already)
    {
        return Refuse($"Version {version} is already kept, as local/releases/{Path.GetFileName(already.File)}. A version names one build for good: what comes next is a new version.");
    }

    // An installation only moves forward, so a version below one that exists could not be installed over it.
    var place = ReleaseOrder.Numbered(version)!;
    var placed = (tags ?? []).Select(tag => (What: $"the tag {tag}", Place: ReleaseOrder.Numbered(tag[1..])))
        .Concat(releases.Select(release => (What: $"the kept release {release.Version}", Place: ReleaseOrder.Numbered(release.Version))))
        .Concat(adhocs.Select(release => (What: $"the kept ad-hoc release {release.Version}", Place: ReleaseOrder.Numbered(release.Version))))
        .Where(existing => existing.Place is not null)
        .OrderByDescending(existing => existing.Place)
        .ToList();
    if (placed.Count > 0 && place < placed[0].Place)
    {
        return Refuse($"Version {version} is lower than {placed[0].What}. An installation does not go backwards, so the version does not either.");
    }

    var was = Recorded().Version;
    File.WriteAllText(versionFile, version + "\n");
    if (Recorded().Version != version)
    {
        return Refuse($"VERSION was written and does not read back as {version}.");
    }

    Say("Version", was is null || was == version ? version : $"{version}, where it was {was}");
    Say("Written to", versionFile);
    if (tags is null)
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
        // A version's release is built from the version's own tag and from nothing else: the tag is there, it
        // is on the commit that is checked out, and the tree is that commit. That is what GitHub's runner has
        // when the owner has pushed the tag, which is the owner's go-ahead for the version.
        const string otherwise = "Here, 'bundle' without --keep checks the version, and 'adhoc' keeps a release to try.";
        if (!isGit)
        {
            return Refuse($"This is not a Git repository, and a version's release is built from the version's tag. {otherwise}");
        }

        var (head, tagged) = (Git("rev-parse", "--verify", "-q", "HEAD"), Git("rev-parse", "--verify", "-q", $"refs/tags/v{version}^{{commit}}"));
        if (head.ExitCode != 0 || tagged.ExitCode != 0)
        {
            return Refuse($"There is no tag v{version}. A version's release is built from the version's tag and from nothing else: GitHub builds it once the owner has pushed the tag. {otherwise}");
        }

        if (tagged.Output.Trim() != head.Output.Trim())
        {
            return Refuse($"The tag v{version} is on commit {tagged.Output.Trim()}, and what is checked out is commit {head.Output.Trim()}. A version's release is built from its tag's commit and no other.");
        }

        var changes = Git("status", "--porcelain").Output.Split('\n', StringSplitOptions.RemoveEmptyEntries);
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

        taggedCommit = tagged.Output.Trim();
    }

    string? engine = null;
    (string? Zip, string Said) upgrade = (null, "not tried: --no-verify was given");
    if (verify)
    {
        if ((engine = Engine(asked.Value("--engine-binary"))) is null || UpgradeFrom(asked.Value("--from"), version, runtime) is not { } from)
        {
            return 2;
        }

        upgrade = from;

        // A release that is kept under a version's name has had its upgrade proven from the oldest release that
        // can be upgraded in place, from that release's own zip, unless it is that release itself.
        var oldest = ReleaseOrder.Numbered(version) == ReleaseOrder.Numbered(Layout.OldestUpgradable);
        if (keep && !oldest && upgrade.Zip is null)
        {
            return Refuse($"The upgrade: {upgrade.Said}. A version's release is not kept without it. Put that zip there, or name it with --from.");
        }

        if (keep && !oldest && VersionIn(upgrade.Zip!) is var earlier && earlier != Layout.OldestUpgradable)
        {
            return Refuse($"{upgrade.Zip} is {(earlier is null ? "not a release that can be read" : "release " + earlier)}. A version's release has its upgrade proven from release {Layout.OldestUpgradable}, the oldest that can be upgraded in place, and from no other.");
        }

        Console.WriteLine(upgrade.Zip is null ? $"The upgrade: {upgrade.Said}." : $"The upgrade is to be {upgrade.Said}.");
    }

    Built? built;
    string? release = null;
    var work = Scratch();
    try
    {
        if ((built = BuildRelease(repository, version, runtime, work)) is null)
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
            if (await Verification.RunAsync(built.Zip, engine!, upgrade.Zip) != 0)
            {
                return Refuse(keep ? "The release did not pass verification and was not kept." : "The release did not pass verification.");
            }
        }

        // SECURITY INVARIANT: a release is kept only if it has been seen to work: unzipped, installed into a sandbox
        // by its own installer, every program in it started and exercised against a real engine on test ports.
        if (keep && (release = Keep(built.Zip, kept)) is null)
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
    Say("Upgrade", upgrade.Said);
    if (release is not null)
    {
        Say("Zip", release);
        Say("Size", $"{new FileInfo(release).Length / 1024.0 / 1024.0:F1} MB");
        Say("SHA-256", Sha256Of(release));
        Console.WriteLine($"Kept. This is version {version}'s release, built from its tag v{version}, on commit {taggedCommit}.");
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
            Console.WriteLine("The version's release is the one GitHub builds from the version's tag. To tag it, once the owner has said so and the change is committed: dotnet run --file tools/release.cs -- tag --write");
        }
    }

    return 0;
}

// ---- adhoc ----------------------------------------------------------------------------------------------------

// An ad-hoc release, in one word: a real, installable release of the tree as it is now, built, verified, and
// kept apart. It is not the version's release. Its name is the version it is on the way to and the time it was
// built, in UTC and to the second, so it can be told from every other and from the version's own, and so it is
// the one thing a release holds that is a date: an ad-hoc release cannot be built again the same, and is never
// tagged.
async Task<int> Adhoc(Asked asked)
{
    if (Recorded() is not { Version: { } version })
    {
        return Refuse($"There is no version to build an ad-hoc release of: {Recorded().Problem}");
    }

    if (thisMac is not ("osx-arm64" or "osx-x64"))
    {
        return Refuse($"'{thisMac}' is not a kind of Mac this can be built for.");
    }

    // An ad-hoc release is on the way to its version. Once that version has a release, what the tree builds
    // comes after it, and would be named as if it came before.
    if (KeptIn(kept).FirstOrDefault(release => release.Version == version) is { } released)
    {
        return Refuse($"Version {version} already has its release, kept as {Path.GetFileName(released.File)}. What the tree is now is on the way to the next version: set that first, with 'set <version>'.");
    }

    if (Tags()?.Contains("v" + version) == true)
    {
        return Refuse($"Version {version} is tagged, as v{version}. What the tree is now is on the way to the next version: set that first, with 'set <version>'.");
    }

    var adhoc = $"{version}-adhoc.{DateTimeOffset.UtcNow.ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture)}";
    var name = $"switchboard-{adhoc}-{thisMac}";

    // The installer goes by the name alone, so its own rules are asked before anything is built: it has to accept
    // the name, and to place it where an ad-hoc release belongs. That is over the oldest release that can be
    // upgraded, over another ad-hoc release of the same version, and beneath the version's own release, which
    // has to be installable over it.
    var another = KeptIn(keptAdhoc).LastOrDefault(release => release.Version.StartsWith(version + "-adhoc.", StringComparison.Ordinal))?.Version ?? $"{version}-adhoc.20000101T000000Z";
    var unfit = new[]
    {
        ReleaseManifest.IsSafeVersion(adhoc) ? null : $"it would not accept '{adhoc}' as a release's name.",
        ReleaseOrder.Refusal(Layout.OldestUpgradable, adhoc) is { } overOldest ? $"over release {Layout.OldestUpgradable}, the oldest that can be upgraded: {overOldest}" : null,
        ReleaseOrder.Refusal(another, adhoc) is { } overAnother ? $"over the ad-hoc release {another}: {overAnother}" : null,
        ReleaseOrder.Refusal(adhoc, version) is { } beneathItsVersion ? $"and version {version}'s own release over it: {beneathItsVersion}" : null,
    }.OfType<string>().ToList();
    if (unfit.Count > 0)
    {
        return Refuse($"The installer would not take {adhoc} as an ad-hoc release of version {version}:\n  {string.Join("\n  ", unfit)}\nNothing was built.");
    }

    // Its name is its time of building, to the second, and two releases do not share a name. Nothing is added
    // to tell them apart: the second is not built.
    if (File.Exists(Path.Combine(keptAdhoc, name + ".zip")))
    {
        return Refuse($"An ad-hoc release named {adhoc} is already kept: it was built within this same second. An ad-hoc release's name is its time of building, and two do not share one. Run this again.");
    }

    if (Engine(asked.Value("--engine-binary")) is not { } engine || UpgradeFrom(asked.Value("--from"), adhoc, thisMac) is not { } upgrade)
    {
        return 2;
    }

    Console.WriteLine($"Ad-hoc release {adhoc}, of the tree as it is now.");
    Console.WriteLine(upgrade.Zip is null ? $"The upgrade: {upgrade.Said}." : $"The upgrade is to be {upgrade.Said}.");

    Built? built;
    string? release;
    var work = Scratch();
    try
    {
        if ((built = BuildRelease(repository, adhoc, thisMac, work)) is null)
        {
            return 1;
        }

        // SECURITY INVARIANT: a release is kept only if it has been seen to work: unzipped, installed into a sandbox
        // by its own installer, every program in it started and exercised against a real engine on test ports.
        Console.WriteLine("Verifying the release...");
        if (await Verification.RunAsync(built.Zip, engine, upgrade.Zip) != 0)
        {
            return Refuse("The ad-hoc release did not pass verification and was not kept.");
        }

        if ((release = Keep(built.Zip, keptAdhoc)) is null)
        {
            return 1;
        }
    }
    finally
    {
        Directory.Delete(work, recursive: true);
    }

    Console.WriteLine();
    Say("Ad-hoc release", $"{adhoc}: not version {version}'s release, and never tagged");
    if (isGit)
    {
        var commit = Git("rev-parse", "--verify", "-q", "HEAD");
        Say("Built of", $"the tree as it was, {(commit.ExitCode == 0 ? "at commit " + commit.Output.Trim() : "with no commit yet")}{(Git("status", "--porcelain").Output.Trim().Length > 0 ? ", with uncommitted changes" : string.Empty)}");
    }

    Say("For", thisMac);
    Say("Holds", $"{built.Manifest.Files.Count} files: the five parts and the documents");
    Say("Manifest", $"SHA-256 {ReleaseManifest.Hash(built.Manifest.ToJson())}");
    Say("Upgrade", upgrade.Said);
    Say("Zip", release);
    Say("Size", $"{new FileInfo(release).Length / 1024.0 / 1024.0:F1} MB");
    Say("SHA-256", Sha256Of(release));
    Console.WriteLine();
    Console.WriteLine("To install it on a Mac that has no SwitchBoard, from a directory only your account can write. 'plan' changes");
    Console.WriteLine("nothing; INSTALL.md in the folder has the steps that follow it:");
    Console.WriteLine($"  unzip {Quoted(release)} && cd {name} && sudo ./installer/switchboard-install plan");
    Console.WriteLine($"To upgrade a Mac that runs release {Layout.OldestUpgradable} or later with it:");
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

    return await Verification.RunAsync(Path.GetFullPath(zip), engine, earlier);
}

// ---- tag ------------------------------------------------------------------------------------------------------

// Sees that the version can be tagged, and prints the command that tags it. With --write it runs that command.
// A tag says that this commit is the version, and the version's release is what GitHub builds from the tag. So
// before there is a tag, the commit is seen to make a release that works: the tree has to be the commit, the
// version must not be tagged, its release notes have to begin with it, and the commit, copied out of Git and
// nothing else, is built as a release and passes verification here.
async Task<int> Tag(Asked asked)
{
    if (Recorded() is not { Version: { } version })
    {
        return Refuse($"There is no version to tag: {Recorded().Problem}");
    }

    if (!isGit)
    {
        return Refuse("This is not a Git repository, so there is nothing to tag.");
    }

    if (thisMac is not ("osx-arm64" or "osx-x64"))
    {
        return Refuse($"'{thisMac}' is not a kind of Mac a release can be built for, so the commit cannot be tried here.");
    }

    var tag = "v" + version;
    var head = Git("rev-parse", "--verify", "-q", "HEAD");
    if (head.ExitCode != 0)
    {
        return Refuse("There is no commit yet, so there is nothing to tag.");
    }

    var commit = head.Output.Trim();
    var changes = Git("status", "--porcelain").Output.Split('\n', StringSplitOptions.RemoveEmptyEntries);
    if (changes.Length > 0)
    {
        return Refuse($"The tree has uncommitted changes, in {changes.Length} path(s), so it is not the commit that would be tagged:\n  "
            + string.Join("\n  ", changes.Take(10)) + (changes.Length > 10 ? "\n  and more" : string.Empty)
            + "\nCommit them or take them out, and run this again. Nothing was tagged.");
    }

    if (Tags()!.Contains(tag))
    {
        return Refuse($"The tag {tag} exists. Tags are not moved, and a version names one build for good: a fix is a new version. Nothing was tagged.");
    }

    // A release's notes begin with the release, and the verification holds a release to that.
    var heading = NotesHeading();
    if (heading is not "## @VERSION@" && heading != $"## {version}")
    {
        return Refuse($"The release notes do not begin with version {version}: their first heading is {(heading is null ? "missing" : $"'{heading}'")}. Open a heading for this version in release/documents/RELEASE-NOTES.md, as '## @VERSION@', and commit it. Nothing was tagged.");
    }

    if (Engine(asked.Value("--engine-binary")) is not { } engine || UpgradeFrom(asked.Value("--from"), version, thisMac) is not { } upgrade)
    {
        return 2;
    }

    Say("Version", version);
    Say("Commit", commit);
    Console.WriteLine("Building the commit as a release, from a copy of it and nothing else, and verifying that...");
    Console.WriteLine(upgrade.Zip is null ? $"The upgrade: {upgrade.Said}." : $"The upgrade is to be {upgrade.Said}.");

    var work = Scratch();
    try
    {
        // The copy is the commit and only the commit: what Git has for it, with nothing of the working tree's
        // that Git ignores, and in another directory than this one. That is what GitHub's runner will have.
        var source = Directory.CreateDirectory(Path.Combine(work, "commit")).FullName;
        var archive = Path.Combine(work, "commit.tar");
        if (Git("archive", "--format=tar", "-o", archive, commit).ExitCode != 0 || Run(work, "/usr/bin/tar", "-xf", archive, "-C", source) != 0)
        {
            return Refuse("The commit could not be copied out of Git. Nothing was tagged.");
        }

        if (BuildRelease(source, version, thisMac, Directory.CreateDirectory(Path.Combine(work, "built")).FullName) is not { } built)
        {
            return Refuse("The commit did not build as a release. Nothing was tagged.");
        }

        Console.WriteLine("Verifying the release...");
        if (await Verification.RunAsync(built.Zip, engine, upgrade.Zip) != 0)
        {
            return Refuse("The release built from the commit did not pass verification. Nothing was tagged.");
        }
    }
    finally
    {
        Directory.Delete(work, recursive: true);
    }

    Console.WriteLine();
    Console.WriteLine($"Commit {commit} builds a release of version {version} that passes verification. What was built for that is deleted.");
    Say("Upgrade", upgrade.Said);

    // An annotated tag, on the commit that was built. It names no file: the version's release is not built here.
    string[] tagging =
    [
        "tag", "-a", tag, "-m", $"SwitchBoard {version}",
        "-m", "The release of this version is built from this tag by the Release workflow on GitHub. Its SHA-256 is on the release that workflow publishes.",
        commit,
    ];
    var command = "git " + string.Join(' ', tagging.Select(Quoted));
    const string pushing = "Pushing the tag is the owner's to do, and is the go-ahead for the release: GitHub builds the version's release from it.";
    if (!asked.Has("--write"))
    {
        Console.WriteLine("The command that tags it:");
        Console.WriteLine($"  {command}");
        Console.WriteLine($"Nothing was tagged. With --write this makes the tag. It never pushes. {pushing}");
        return 0;
    }

    var tagged = Git(tagging);
    var points = Git("rev-parse", "--verify", "-q", $"refs/tags/{tag}^{{commit}}");
    var kind = Git("cat-file", "-t", $"refs/tags/{tag}");
    if (tagged.ExitCode != 0 || points.Output.Trim() != commit || kind.Output.Trim() != "tag")
    {
        return Refuse($"The tag was not made as asked: {(tagged.Error.Trim() is { Length: > 0 } said ? said : "it does not read back as an annotated tag on the commit")}\nThe command was:\n  {command}");
    }

    Say("Tagged", $"{tag}, annotated, on commit {commit}");
    Console.WriteLine(Git("tag", "-l", "--format=%(contents)", tag).Output.TrimEnd());
    Console.WriteLine($"Nothing was pushed. {pushing}");
    return 0;
}

// ---- the two words for the workflow that publishes ------------------------------------------------------------

// The version an upgrade to this one is proven from, alone on a line: the oldest release that can be upgraded
// in place, which is the installer's own to say. Nothing at all when this version is that release.
int UpgradesFrom()
{
    if (Recorded() is not { Version: { } version })
    {
        return Refuse($"There is no version: {Recorded().Problem}");
    }

    if (ReleaseOrder.Numbered(version) != ReleaseOrder.Numbered(Layout.OldestUpgradable))
    {
        Console.WriteLine(Layout.OldestUpgradable);
    }

    return 0;
}

// This version's section of the release notes, as a release has it: filled in, from the heading that is the
// version's to the next heading of a release, and nothing else.
int Notes()
{
    if (Recorded() is not { Version: { } version })
    {
        return Refuse($"There is no version: {Recorded().Problem}");
    }

    if (!File.Exists(notesFile) || Filled(File.ReadAllText(notesFile), version, $"switchboard-{version}-{thisMac}") is not { Text: { } notes })
    {
        return Refuse("release/documents/RELEASE-NOTES.md is not there, or holds a word between @ signs that the release tool does not know.");
    }

    var lines = notes.Split('\n');
    var from = Array.IndexOf(lines, $"## {version}");
    if (from < 0)
    {
        return Refuse($"The release notes have no section for version {version}: no line reads '## {version}', written out or as '## @VERSION@'.");
    }

    var to = Array.FindIndex(lines, from + 1, line => line.StartsWith("## ", StringComparison.Ordinal));
    Console.WriteLine(string.Join('\n', lines[from..(to < 0 ? lines.Length : to)]).TrimEnd());
    return 0;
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

// Why a name cannot be a version's, or nothing when it can. The first two are the installer's own rules, asked
// of the installer's code: whether it accepts the name, and whether it can place it in the order of releases.
// The third keeps a version apart from what this tool names that is not a version's release.
static string? NotAVersion(string name) =>
    !ReleaseManifest.IsSafeVersion(name) ? "The installer would not accept it as a release's name: it takes letters, digits, dots, and dashes, as in 0.3.0."
    : ReleaseOrder.Numbered(name) is null ? "The installer could not place it in the order of releases: what stands before the first dash has to be numbers with dots between them, as in 0.3.0."
    : name.Contains("-adhoc", StringComparison.OrdinalIgnoreCase) ? "A name with '-adhoc' in it is an ad-hoc release's, which is not a version's release."
    : name.EndsWith("-try", StringComparison.OrdinalIgnoreCase) ? "A name that ends in '-try' is what 'build' gives programs to try by hand, which are not a release."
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
static string? Keep(string zipped, string directory)
{
    Directory.CreateDirectory(directory);
    var target = Path.Combine(directory, Path.GetFileName(zipped));
    var arriving = Path.Combine(directory, $".{Path.GetFileName(zipped)}.{Path.GetRandomFileName()[..6]}");
    try
    {
        File.Copy(zipped, arriving);
        File.Move(arriving, target, overwrite: false);
    }
    catch (IOException) when (File.Exists(target))
    {
        Console.Error.WriteLine($"{target} was kept while this one was being built, and nothing is kept in place of a kept release. This one was not kept.");
        return null;
    }
    finally
    {
        File.Delete(arriving);
    }

    if (Sha256Of(target) != Sha256Of(zipped))
    {
        Console.Error.WriteLine($"{target} is not the zip that was verified. Delete it; nothing was kept.");
        return null;
    }

    return target;
}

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

    return new FileInfo(engine).ResolveLinkTarget(returnFinalTarget: true)?.FullName ?? Path.GetFullPath(engine);
}

// The earlier release an upgrade is proven from, and what to say of it. An upgrade is proven from the oldest
// release that can be upgraded in place, from its own zip as it was handed over: so where none is named, the
// kept zip of that release is the one. Where that is not kept, nothing stands in for it: the upgrade is not
// proven, and that is said. Nothing, after saying why, when what was named is not a zip.
(string? Zip, string Said)? UpgradeFrom(string? named, string version, string runtime)
{
    if (named is not null)
    {
        if (!File.Exists(named) || !named.EndsWith(".zip", StringComparison.Ordinal))
        {
            Console.Error.WriteLine("--from names the zip of an earlier release, to upgrade from.");
            return null;
        }

        return (Path.GetFullPath(named), $"proven from {Path.GetFullPath(named)}, which was named");
    }

    if (ReleaseOrder.Numbered(version) == ReleaseOrder.Numbered(Layout.OldestUpgradable))
    {
        return (null, $"none to prove: this is release {Layout.OldestUpgradable}, the oldest that can be upgraded in place");
    }

    var oldest = Path.Combine(kept, $"switchboard-{Layout.OldestUpgradable}-{runtime}.zip");
    return File.Exists(oldest)
        ? (oldest, $"proven from release {Layout.OldestUpgradable}, the oldest that can be upgraded in place, with {oldest}")
        : (null, $"NOT PROVEN. The zip of release {Layout.OldestUpgradable}, the oldest that can be upgraded in place, is not kept as {oldest}, and nothing stands in for it");
}

// The first heading of a release in the release notes, as it is written there, or nothing when there is none.
string? NotesHeading() =>
    File.Exists(notesFile) ? File.ReadLines(notesFile).FirstOrDefault(line => line.StartsWith("## ", StringComparison.Ordinal)) : null;

// The version the release in a zip says it is, in its manifest, or nothing when that cannot be read.
static string? VersionIn(string zip)
{
    var manifest = Capture("/private/tmp", "/usr/bin/unzip", "-p", zip, $"{Path.GetFileNameWithoutExtension(zip)}/{ReleaseManifest.FileName}");
    try
    {
        return manifest.ExitCode == 0 ? ReleaseManifest.Parse(System.Text.Encoding.UTF8.GetBytes(manifest.Output)).Version : null;
    }
    catch (Exception unreadable) when (unreadable is JsonException or InvalidDataException)
    {
        return null;
    }
}

// The tags that name a version, in the order Git lists them, or nothing where this is not a Git repository.
List<string>? Tags() =>
    isGit ? [.. Git("tag", "--list", "v*").Output.Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(tag => tag.Trim())] : null;

// Git, asked about this repository and no other, and told to take no lock it could do without, so that asking
// writes nothing.
(int ExitCode, string Output, string Error) Git(params string[] arguments) =>
    Capture(repository, "git", ["--no-optional-locks", .. arguments]);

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

    return new Built(name, folder, zipped, manifest);
}

// Where the documents a release carries are, in the source in a directory.
static string DocumentsOf(string source) => Path.Combine(source, "release", "documents");

// The documents a first-time user reads sit at the top of the folder, with the version and the name of what
// is being built filled in so that every command in them can be copied as it stands. They are in every build
// this tool makes: a version's release, an ad-hoc release, and the programs published to try by hand, each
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
static string Scratch()
{
    var made = Capture("/private/tmp", "/usr/bin/mktemp", "-d", "/private/tmp/sbr.XXXXXX");
    return made.ExitCode == 0 && Directory.Exists(made.Output.Trim())
        ? made.Output.Trim()
        : throw new InvalidOperationException($"No directory could be made under /private/tmp: {made.Error.Trim()}");
}

static string Sha256Of(string file)
{
    using var content = File.OpenRead(file);
    return Convert.ToHexStringLower(SHA256.HashData(content));
}

// A word of a command as a shell takes it: as it stands when nothing in it means anything to a shell.
static string Quoted(string word) =>
    word.Length > 0 && word.All(character => char.IsAsciiLetterOrDigit(character) || character is '/' or '.' or '-' or '_' or ':' or '+' or '=' or ',')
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
static ProcessStartInfo WithoutTheRunnersWord(ProcessStartInfo start)
{
    start.Environment.Remove("CI");
    return start;
}

// Runs a program and lets it write where this writes.
static int Run(string workingDirectory, string program, params string[] arguments)
{
    var start = WithoutTheRunnersWord(new ProcessStartInfo(program) { WorkingDirectory = workingDirectory, UseShellExecute = false });
    foreach (var argument in arguments)
    {
        start.ArgumentList.Add(argument);
    }

    using var process = Process.Start(start) ?? throw new InvalidOperationException($"{program} could not be started.");
    process.WaitForExit();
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
    var output = process.StandardOutput.ReadToEndAsync();
    var error = process.StandardError.ReadToEndAsync();
    process.WaitForExit();
    return (process.ExitCode, output.GetAwaiter().GetResult(), error.GetAwaiter().GetResult());
}

/// <summary>What a word was given: the one thing that is no option, where it takes one, and each option under its name.</summary>
sealed record Asked(string? Thing, IReadOnlyDictionary<string, string?> Options)
{
    public bool Has(string option) => Options.ContainsKey(option);

    public string? Value(string option) => Options.GetValueOrDefault(option);
}

/// <summary>A release that is kept: its zip, and the version and the kind of Mac its name says.</summary>
sealed record Kept(string File, string Version, string Runtime);

/// <summary>A release as it was built: its name, its folder, its zip, and its manifest.</summary>
sealed record Built(string Name, string Folder, string Zip, ReleaseManifest Manifest);
