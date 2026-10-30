using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Engine;

namespace SwitchBoard.Network.Domain.Engine;

/// <summary>Immutable caller preconditions. The future broker must recheck its own state and artifact.</summary>
public sealed record RestartIntent
{
    private RestartIntent(VerifiedNetworkState expectedState, long expectedGeneration, long expectedFencingEpoch)
    {
        ExpectedState = expectedState;
        ExpectedGeneration = expectedGeneration;
        ExpectedFencingEpoch = expectedFencingEpoch;
    }

    public VerifiedNetworkState ExpectedState { get; }

    public long ExpectedGeneration { get; }

    public long ExpectedFencingEpoch { get; }

    public static Result<RestartIntent, Error> Create(VerifiedNetworkState expectedState, long expectedGeneration, long expectedFencingEpoch)
    {
        // SECURITY INVARIANT: Restart has explicit Running/Sealed preconditions. Stopped requires Start;
        // absent or unknown preconditions never become permission to act.
        if (expectedState is not (VerifiedNetworkState.Running or VerifiedNetworkState.Sealed)
            || expectedGeneration <= 0 || expectedFencingEpoch <= 0)
        {
            return new InvalidValueError("Restart requires Running or Sealed and positive generation and fencing epoch; Stopped requires Start.");
        }

        return new RestartIntent(expectedState, expectedGeneration, expectedFencingEpoch);
    }
}
