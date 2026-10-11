using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Contracts.Audit;

namespace SwitchBoard.Platform.Application.Audit;

/// <summary>
/// Tells the Audit context to verify the trail and to keep what it found, for whoever reads the trail next.
/// Sent by the store's trimmer in the step that trims, after the trim: once as the daemon starts and then once
/// a day. No program sends it, and nothing else does.
/// </summary>
/// <remarks>
/// It is upkeep and not a control action, so it is not a control command and leaves no audit entry. It reads
/// the store and writes nothing to it. What it found is in the trail's own answer; a trail that does not verify
/// is in the log as well, once, and again only when what is found changes.
/// </remarks>
public sealed record RefreshAuditIntegrity;

/// <summary>Has the trail verified and what was found kept, once. In the running program that is a <see cref="RefreshAuditIntegrity"/> sent on the message bus.</summary>
internal delegate Task<Result<AuditIntegrityDto, Error>> AuditIntegrityRefresher(CancellationToken cancellationToken);
