namespace SwitchBoard.Platform.Contracts.Audit;

/// <summary>The control actions SwitchBoard audits. Values are persisted; never renumber them.</summary>
public enum ControlActionKind
{
    SelectProxy = 1,
    IssueAccessToken = 2,
    RevokeAccessToken = 3,
    OpenEngineUi = 4,
    CloseEngineUi = 5,
    SetRecoveryMode = 6,
    ApproveMachineBaseline = 7,
    RestartEngine = 8,
    ReserveEngineRestart = 9,
}
