using SwitchBoard.Network.Internal.Connectivity;

namespace SwitchBoard.Network.Application.Connectivity;

/// <summary>
/// The signal as the monitor holds it: raised by whatever changed the mode in this program, and taken by the
/// monitor, which then reads the mode again.
/// </summary>
internal sealed class RecoveryModeSignal : IRecoveryModeSignal
{
    private TaskCompletionSource _raised = Lowered();

    /// <summary>Completes when the signal is raised. The monitor sleeps on it, so that a change wakes it.</summary>
    public Task Raised => Volatile.Read(ref _raised).Task;

    public void Changed() => Volatile.Read(ref _raised).TrySetResult();

    /// <summary>
    /// Says whether the signal was raised, and lowers it. Only the monitor takes it, and it reads the mode
    /// after taking, never before: a change that is announced while the signal is being lowered was stored
    /// before it was announced, so the reading that follows has it.
    /// </summary>
    public bool Take()
    {
        if (!Volatile.Read(ref _raised).Task.IsCompleted)
        {
            return false;
        }

        Volatile.Write(ref _raised, Lowered());
        return true;
    }

    private static TaskCompletionSource Lowered() => new(TaskCreationOptions.RunContinuationsAsynchronously);
}
