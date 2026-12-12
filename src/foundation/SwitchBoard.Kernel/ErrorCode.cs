namespace SwitchBoard.Kernel;

/// <summary>
/// Categorized failure codes returned across SwitchBoard boundaries.
/// Values are frozen once assigned.
/// </summary>
public enum ErrorCode
{
    None = 0,
    InvalidValue = 1,
    BusinessRule = 2,
    NotFound = 3,
    Unauthorized = 4,
    Forbidden = 5,
    Conflict = 6,
    Timeout = 7,
    Unavailable = 8,
    ValidationFailed = 9,
    ProtocolViolation = 10,
    SecurityViolation = 11,
    EngineError = 12,
    InventoryNotAsSeen = 13,
    NothingReadToApprove = 14,
    Internal = 15,
    GeodataRequired = 16,
}
