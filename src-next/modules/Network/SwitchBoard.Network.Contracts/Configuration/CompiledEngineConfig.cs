namespace SwitchBoard.Network.Contracts.Configuration;

/// <summary>
/// Opaque compiled engine configuration payload emitted by the engine compiler adapter
/// and independently verified by the privileged supervisor before offline engine validation.
/// </summary>
// SECURITY INVARIANT: INV-SECRETS-ISOLATED
// Payload contains materialized exit credentials; ToString() strictly prints metadata and SHA-256 digest only.
public sealed record CompiledEngineConfig(
    string Payload,
    string PayloadSha256Hex,
    bool RequiresProcessRestart,
    IReadOnlyList<string> EngineTunnelRoutes,
    IReadOnlyList<string> RouteExclusions,
    IReadOnlyList<string> GuardTunnelRoutes,
    string? SessionDnsTarget,
    IReadOnlySet<GeodataKind> RequiredGeodataKinds)
{
    public override string ToString() =>
        $"CompiledEngineConfig {{ Sha256 = {PayloadSha256Hex}, PayloadLength = {Payload.Length}, RequiresProcessRestart = {RequiresProcessRestart}, EngineRoutes = {EngineTunnelRoutes.Count}, GuardRoutes = {GuardTunnelRoutes.Count}, SessionDns = {SessionDnsTarget ?? "none"} }}";
}
