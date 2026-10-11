namespace SwitchBoard.Network.Contracts.Connectivity;

/// <summary>Why a check of this Mac's routes could not tell. What could not be told is never counted as in order.</summary>
public enum RouteNotToldReason
{
    /// <summary>Nothing has been read yet: the program has only just started, or does not read on a clock.</summary>
    NotReadYet = 1,

    /// <summary>
    /// No longer said. It was the reason for everything while the source was not asked on a version of macOS it
    /// was not verified on; the source is asked on every version now, and what would be in order on one nobody
    /// checked is <see cref="UnverifiedVersion"/>. The name and its number are kept.
    /// </summary>
    OutsideVerifiedBuilds = 2,

    /// <summary>macOS refused the account SwitchBoard runs as, or held back what was asked for.</summary>
    Refused = 3,

    /// <summary>The call failed, or reading failed in a way that is a defect in SwitchBoard.</summary>
    Failed = 4,

    /// <summary>What macOS answered is not what it answered when the source was verified. It is refused, not guessed at.</summary>
    NotUnderstood = 5,

    /// <summary>macOS answered with more than is read.</summary>
    TooMuch = 6,

    /// <summary>The source did not answer within its deadline, or its last reading has still not come back.</summary>
    NoAnswerInTime = 7,

    /// <summary>The engine could not be asked about its tunnel, or named no device for it.</summary>
    EngineDidNotSay = 8,

    /// <summary>It does not apply now: the tunnel is off, or has no route of its own to compare with.</summary>
    DoesNotApply = 9,

    /// <summary>No route for everything names a link, a gateway on it, and the range that gateway is in.</summary>
    NoPrimaryLink = 10,

    /// <summary>The table holds no neighbour's entry for the gateway, or one without a hardware address.</summary>
    NoNeighbourEntry = 11,

    /// <summary>This network is seen for the first time since the program started, so there is nothing to compare with.</summary>
    FirstSeenNow = 12,

    /// <summary>
    /// It was read, and looked in order, on a version of macOS the source was not verified on, or on one that
    /// could not be told. What is read there is not counted as in order.
    /// </summary>
    UnverifiedVersion = 13,
}
