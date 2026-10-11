using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Domain.Engine;

namespace SwitchBoard.Network.Internal.Engine;

/// <summary>
/// Makes the leak audit for whoever asks. One audit is under way at a time, and whoever asks while one is,
/// waits for that one and is handed it. An audit that was just made is handed again to whoever asks next, for a
/// few seconds and no longer, so that asking often costs the engine what asking now and then costs.
/// </summary>
public interface ILeakAuditor
{
    /// <summary>
    /// The audit of the engine as it is running now, or an <see cref="EngineUnavailableError"/> when the engine
    /// did not answer. It is made only because someone asked: nothing makes one on a timer.
    /// </summary>
    Task<Result<LeakAudit, Error>> AuditAsync(CancellationToken cancellationToken);
}
