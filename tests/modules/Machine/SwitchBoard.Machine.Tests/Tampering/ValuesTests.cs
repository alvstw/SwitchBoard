using System.Reflection;
using System.Runtime.CompilerServices;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Machine.Abstractions.Tampering;
using SwitchBoard.Machine.Application.Tampering;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Domain.Tampering;
using SwitchBoard.Machine.Internal.Tampering;
using SwitchBoard.Machine.Tests.Fakes;

namespace SwitchBoard.Machine.Tests.Tampering;

/// <summary>The values a watched set is made of: a member's identity, its fingerprint, and who approved it.</summary>
public sealed class ValuesTests
{
    [Theory]
    [InlineData("com.example.agent")]
    [InlineData("com.example.agent /Library/Application Support/Example/agent (Example Developer, ABCDE12345)")]
    [InlineData("/etc/pam.d/sudo")]
    [InlineData("Ünïcödé /Library/Exämple/日本語 𝄞")]
    public void An_identity_that_can_be_shown_as_it_is_is_taken_as_it_is(string identity) =>
        Assert.Equal(identity, MemberIdentity.Create(identity).Value.Value);

    // SECURITY INVARIANT: an identity is text this Mac gave, and it ends up on a terminal and on a page. Nothing
    // that moves a cursor, hides text, or turns it round is taken, and neither is half a character.
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" leading")]
    [InlineData("trailing ")]
    [InlineData("a\nb")]
    [InlineData("a\u001b[2Jb")]
    [InlineData("a\u202eb")]
    [InlineData("a\u200bb")]
    [InlineData("a\u2028b")]
    [InlineData("a\ue000b")]
    public void An_identity_that_cannot_be_shown_as_it_is_is_refused(string? identity) =>
        Assert.IsType<InvalidValueError>(MemberIdentity.Create(identity).Error);

    // Made when the test runs: an attribute's text is written as UTF-8, and half a character does not survive it.
    [Theory]
    [InlineData(0xd800, "b")]
    [InlineData(0xdbff, "")]
    [InlineData(0xdc00, "b")]
    [InlineData(0xdfff, "")]
    public void An_identity_that_holds_half_a_character_is_refused(int half, string after) =>
        Assert.IsType<InvalidValueError>(MemberIdentity.Create($"a{(char)half}{after}").Error);

    [Fact]
    public void An_identity_has_a_limit_on_its_length()
    {
        Assert.True(MemberIdentity.Create(new string('a', TamperingConsts.MaxIdentityLength)).IsSuccess);
        Assert.True(MemberIdentity.Create(new string('a', TamperingConsts.MaxIdentityLength + 1)).IsFailure);
    }

    // Two members are one only when their identities are the same, character for character: no culture decides it.
    [Fact]
    public void Identities_are_ordered_and_compared_by_their_characters_alone()
    {
        var upper = MemberIdentity.Create("B").Value;
        var lower = MemberIdentity.Create("a").Value;
        var composed = MemberIdentity.Create("é").Value;
        var decomposed = MemberIdentity.Create("é").Value;

        Assert.True(upper.CompareTo(lower) < 0);
        Assert.NotEqual(composed, decomposed);
        Assert.NotEqual(0, composed.CompareTo(decomposed));
    }

    // SECURITY INVARIANT: the inventory is a map of this Mac's weak places. A member that ends up in a log line or
    // an exception says what it is, and never which.
    [Fact]
    public void A_member_and_its_identity_never_print_what_the_member_is()
    {
        var member = MadeUp.LaunchItem("com.example.agent");

        Assert.DoesNotContain("example", member.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("example", member.Identity.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("example", $"{member}", StringComparison.OrdinalIgnoreCase);
    }

    // SECURITY INVARIANT: nothing that holds a member's identity prints it: not the model's records, not a row as
    // the store holds it, and not the records of an answer. Interpolated into a log line or an exception, each
    // says what it is and how many, and never which.
    [Fact]
    public void Nothing_that_holds_a_members_identity_prints_it()
    {
        const string Secret = "com.example.secret-agent";
        var at = new DateTimeOffset(2026, 10, 12, 8, 0, 0, TimeSpan.Zero);
        var running = MacOSVersion.Create("27.0.1").Value;
        var member = MadeUp.Member(Secret);
        var reading = SetReading.Of(WatchedSet.LaunchItems, [member], "fake:LaunchItems", at, "Made up.").TakenOn(running, VerifiedVersions.Of("27.0.1", "27.0.1"));
        var inventory = Inventory.From(at, running, [reading]);
        var stored = new StoredMember(Guid.CreateVersion7(at).ToString("D"), "01900000-0000-7000-8000-000000000001", Secret, member.Fingerprint.Value);
        var baseline = MachineBaseline.Stored([new StoredSet("01900000-0000-7000-8000-000000000001", (int)WatchedSet.LaunchItems, at, "test-operator", false, null)], [stored]);
        var comparison = baseline.Compare(Inventory.From(at, running, [SetReading.Of(WatchedSet.LaunchItems, [MadeUp.Member(Secret, "second")], "fake:LaunchItems", at, "Made up.").TakenOn(running, VerifiedVersions.Of("27.0.1", "27.0.1"))]))
            .Single(compared => compared.Reading.Set == WatchedSet.LaunchItems);
        var answer = baseline.ToDto(inventory);
        var set = answer.Sets.Single(held => held.Set == WatchedSet.LaunchItems);
        var changed = Assert.Single(comparison.Changes);
        var changeDto = new MemberChangeDto(changed.Kind, changed.Identity.Value, changed.Approved?.Value, changed.Now?.Value);

        object[] holders =
        [
            member, member.Identity, reading, inventory, stored, Assert.Single(baseline.Sets), Assert.Single(Assert.Single(baseline.Sets).Members),
            comparison, changed, answer, set, Assert.Single(set.Members), changeDto, new BaselineApproval(null, baseline.Sets, []),
        ];

        Assert.All(holders, holder => Assert.DoesNotContain("secret", holder.ToString(), StringComparison.OrdinalIgnoreCase));
        Assert.All(holders, holder => Assert.DoesNotContain("secret", $"{holder}", StringComparison.OrdinalIgnoreCase));
    }

    // A record prints every value it holds unless it says otherwise, so every record of the module's that holds an
    // identity, or holds what holds one, says how it prints. A class or a struct that does not prints its name.
    // It is asked of every assembly of the module these tests reference. The two they do not are named: their rows
    // and readings are classes, and a record that holds an identity added to them is not seen here. Whether what a
    // record prints in its own words holds no identity is for the test above, which prints them.
    [Fact]
    public void Every_record_of_the_module_that_holds_an_identity_says_how_it_prints()
    {
        Assembly[] scanned =
        [
            typeof(Member).Assembly, typeof(MemberDto).Assembly, typeof(IInventoryRecord).Assembly, typeof(InventoryRecord).Assembly,
            typeof(IInventoryReader).Assembly,
        ];
        string[] notReferencedHere = ["SwitchBoard.Machine.MacOS", "SwitchBoard.Machine.Persistence"];
        var projects = Directory.GetDirectories(Path.Combine(RepositoryRoot(), "src", "modules", "Machine")).Select(Path.GetFileName).Order(StringComparer.Ordinal);
        Assert.Equal(projects, scanned.Select(assembly => assembly.GetName().Name).Concat(notReferencedHere).Order(StringComparer.Ordinal));

        var holders = scanned
            .SelectMany(assembly => assembly.GetTypes())
            .Where(type => !type.IsInterface && !type.IsDefined(typeof(CompilerGeneratedAttribute), inherit: false))
            .Where(type => HoldsAnIdentity(type, []))
            .ToList();

        Assert.Contains(typeof(StoredMember), holders);
        Assert.Contains(typeof(MemberDto), holders);
        Assert.Contains(typeof(BaselineApproval), holders);
        Assert.Contains(typeof(TamperingDto), holders);
        Assert.All(holders, type => Assert.False(
            type.GetMethod(nameof(ToString), Type.EmptyTypes)!.IsDefined(typeof(CompilerGeneratedAttribute), inherit: false),
            $"{type.Name} prints every value it holds."));
    }

    // A type holds an identity where it is one, where it holds one as text under that name, as the records of an
    // answer do, or where anything it shows holds one: a property, a field, an element, or a type argument of one.
    private static bool HoldsAnIdentity(Type type, HashSet<Type> seen)
    {
        if (type == typeof(MemberIdentity))
        {
            return true;
        }

        if (type.Namespace?.StartsWith("SwitchBoard.", StringComparison.Ordinal) != true || !seen.Add(type))
        {
            return type.IsArray ? HoldsAnIdentity(type.GetElementType()!, seen) : type.IsGenericType && type.GetGenericArguments().Any(argument => HoldsAnIdentity(argument, seen));
        }

        var shown = type.GetProperties(BindingFlags.Public | BindingFlags.Instance).Select(property => (property.Name, Type: property.PropertyType))
            .Concat(type.GetFields(BindingFlags.Public | BindingFlags.Instance).Select(field => (field.Name, Type: field.FieldType)));
        return shown.Any(value => (value.Name == "Identity" && value.Type == typeof(string)) || HoldsAnIdentity(value.Type, seen));
    }

    private static string RepositoryRoot()
    {
        for (var folder = new DirectoryInfo(AppContext.BaseDirectory); folder is not null; folder = folder.Parent)
        {
            if (File.Exists(Path.Combine(folder.FullName, "SwitchBoard.slnx")))
            {
                return folder.FullName;
            }
        }

        throw new InvalidOperationException("The repository these tests were built from was not found above where they run.");
    }

    [Fact]
    public void A_fingerprint_is_a_sha_256_in_lowercase_hexadecimal()
    {
        var fingerprint = Fingerprint.Of("made-up"u8);

        Assert.Equal(TamperingConsts.DigestLength, fingerprint.Value.Length);
        Assert.Equal(fingerprint, Fingerprint.Create(fingerprint.Value).Value);
        Assert.Matches("^[0-9a-f]{64}$", fingerprint.Value);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde")]
    [InlineData("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0")]
    [InlineData("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF")]
    [InlineData("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeg")]
    [InlineData(" 123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")]
    public void What_is_not_a_sha_256_in_lowercase_hexadecimal_is_no_fingerprint(string? value)
    {
        Assert.True(Fingerprint.Create(value).IsFailure);
        Assert.False(Fingerprint.IsDigest(value));
    }

    [Fact]
    public void Whoever_approves_is_named_as_the_audit_trail_names_them_cleaned_and_bounded()
    {
        Assert.Equal("dashboard", Approver.Create("  dashboard ").Value.Value);
        Assert.Equal("a b", Approver.Create("a\u001bb").Value.Value);
        Assert.Equal(TamperingConsts.MaxApproverLength, Approver.Create(new string('a', 500)).Value.Value.Length);
        Assert.IsType<InvalidValueError>(Approver.Create(null).Error);
        Assert.IsType<InvalidValueError>(Approver.Create(" \n ").Error);
    }

    // Whatever name an approval writes is read back as the name it wrote, so that no approval is lost to its own
    // name; and what is stored is taken only as an approval wrote it.
    [Theory]
    [InlineData("dashboard")]
    [InlineData("  dashboard ")]
    [InlineData("a\u001bb")]
    [InlineData("a\ud83d\ude00b")]
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa b")]
    public void A_name_an_approval_writes_is_read_back_as_it_was_written(string name)
    {
        var written = Approver.Create(name).Value;

        Assert.Equal(written, Approver.Stored(written.Value).Value);
        Assert.Equal(written.Value == name, Approver.Stored(name).HasValue);
    }
}
