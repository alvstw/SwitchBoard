namespace SwitchBoard.Machine.Domain.Tampering;

/// <summary>One thing in a watched set: what it is, and what it is made of.</summary>
public sealed record Member(MemberIdentity Identity, Fingerprint Fingerprint)
{
    // The inventory is a map of this Mac's weak places. A member that ends up in a log line or an exception says
    // that it is one, and never which.
    public override string ToString() => "a member of a watched set";
}
