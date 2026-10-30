using System.Security.Cryptography;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Domain.Audit;

namespace SwitchBoard.Platform.Tests.Audit;

public sealed class OperationAuditLinkTests
{
    private static readonly AuditEntryContent Accepted = new(
        Guid.Parse("0192f0c1-a2b3-7c4d-8e5f-60718293a4b5"), 1_791_619_200_123, 2, null, "operator",
        8, "engine", null, "restart", 4, "Accepted",
        Guid.Parse("0192f0c1-a2b3-7c4d-8e5f-60718293a4b6"), Guid.Parse("0192f0c1-a2b3-7c4d-8e5f-60718293a4b7"), 2);

    // Independently written from the agreed v2 encoding: prefix 2, all old fields in their old order,
    // followed by the two optional identifiers. The expected digest was computed with Python hashlib.
    private const string Encoded =
        "0000000000000000000000000000000000000000000000000000000000000000"
        + "02" // encoding version
        + "0000000000000001" // sequence
        + "0192f0c1a2b37c4d8e5f60718293a4b5" // entry id
        + "000001a124d3747b" // occurred at, ms UTC
        + "0000000000000002" // local operator
        + "00" // no token
        + "00000008" + "6f70657261746f72" // operator
        + "0000000000000008" // RestartEngine
        + "00000006" + "656e67696e65" // engine
        + "00" // no previous value
        + "01" + "00000007" + "72657374617274" // restart
        + "0000000000000004" // Accepted
        + "01" + "00000008" + "4163636570746564" // reason
        + "01" + "0192f0c1a2b37c4d8e5f60718293a4b6" // request id
        + "01" + "0192f0c1a2b37c4d8e5f60718293a4b7"; // operation id

    private const string Digest = "c8e0da913baa71ec319e93ea04678d2ea74db03225221d9f23bc23fd15f512c1";

    // SECURITY INVARIANT: new correlation is chained by the versioned encoding, with independent bytes.
    [Fact]
    public void V2_matches_an_independently_worked_byte_vector()
    {
        Assert.Equal(Digest, Convert.ToHexStringLower(SHA256.HashData(Convert.FromHexString(Encoded))));
        Assert.Equal(Digest, AuditLink.Origin.Then(1, Accepted).ToString());
    }

    [Fact]
    public void Both_identifiers_and_the_version_affect_the_link()
    {
        var link = AuditLink.Origin.Then(1, Accepted);
        Assert.NotEqual(link, AuditLink.Origin.Then(1, Accepted with { RequestId = Accepted.OperationId }));
        Assert.NotEqual(link, AuditLink.Origin.Then(1, Accepted with { OperationId = Accepted.RequestId }));
        Assert.NotEqual(link, AuditLink.Origin.Then(1, Accepted with { RequestId = null, OperationId = null }));
        var noCorrelation = Accepted with { RequestId = null, OperationId = null };
        Assert.NotEqual(AuditLink.Origin.Then(1, noCorrelation), AuditLink.Origin.Then(1, noCorrelation with { EncodingVersion = 1 }));
    }

    public static TheoryData<AuditEntryContent> Unreadable => new()
    {
        Accepted with { EncodingVersion = 0 },
        Accepted with { EncodingVersion = 3 },
        Accepted with { EncodingVersion = 1 },
        Accepted with { RequestId = null },
        Accepted with { OperationId = Guid.Empty },
        Accepted with { RequestId = Guid.Parse("0192f0c1-a2b3-4c4d-8e5f-60718293a4b6") },
        Accepted with { OperationId = Guid.Parse("0192f0c1-a2b3-7c4d-ce5f-60718293a4b7") },
    };

    // SECURITY INVARIANT: unknown versions, v1 with correlation and malformed pairs are never silently v1.
    [Theory]
    [MemberData(nameof(Unreadable))]
    public void Unreadable_encoding_is_found_as_tampering_without_throwing_from_the_walk(AuditEntryContent unreadable)
    {
        var walk = new AuditChainWalk(AuditChainStart.OfTheWholeTrail);
        walk.Take(1, unreadable, AuditLink.Origin.Then(1, Accepted));
        var integrity = walk.Conclude(1);
        Assert.False(integrity.Intact);
        Assert.Equal(new AuditBreak(1, AuditBreakKind.Altered), integrity.FirstBreak);
    }

    [Fact]
    public void An_unreadable_following_row_cannot_vouch_for_an_altered_predecessor()
    {
        var link = AuditLink.Origin.Then(1, Accepted);
        var walk = new AuditChainWalk(AuditChainStart.OfTheWholeTrail);
        Assert.True(walk.Take(1, Accepted with { Target = "altered" }, link));
        Assert.False(walk.Take(2, Accepted with { EncodingVersion = 9 }, link));
        Assert.Equal(new AuditBreak(1, AuditBreakKind.ReorderedOrReplaced), walk.Conclude(2).FirstBreak);
    }
}
