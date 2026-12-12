namespace SwitchBoard.Kernel;

/// <summary>
/// Base type for expected domain and boundary failures. Callers decide by the error's concrete type.
/// </summary>
public abstract record Error(ErrorCode Code, string Message, string? Detail = null);

public sealed record InvalidValueError(string Message, string? Detail = null)
    : Error(ErrorCode.InvalidValue, Message, Detail);

public sealed record BusinessRuleError(string Message, string? Detail = null)
    : Error(ErrorCode.BusinessRule, Message, Detail);

public sealed record NotFoundError(string Message, string? Detail = null)
    : Error(ErrorCode.NotFound, Message, Detail);

public sealed record ConflictError(string Message, string? Detail = null)
    : Error(ErrorCode.Conflict, Message, Detail);

public sealed record UnauthorizedError(string Message, string? Detail = null)
    : Error(ErrorCode.Unauthorized, Message, Detail);

public sealed record ForbiddenError(string Message, string? Detail = null)
    : Error(ErrorCode.Forbidden, Message, Detail);

public sealed record TimeoutError(string Message, string? Detail = null)
    : Error(ErrorCode.Timeout, Message, Detail);

public sealed record UnavailableError(string Message, string? Detail = null)
    : Error(ErrorCode.Unavailable, Message, Detail);

public sealed record ValidationFailedError(string Message, string? Detail = null)
    : Error(ErrorCode.ValidationFailed, Message, Detail);

public sealed record ProtocolViolationError(string Message, string? Detail = null)
    : Error(ErrorCode.ProtocolViolation, Message, Detail);

public sealed record SecurityViolationError(string Message, string? Detail = null)
    : Error(ErrorCode.SecurityViolation, Message, Detail);

public sealed record InternalError(string Message, string? Detail = null)
    : Error(ErrorCode.Internal, Message, Detail);
