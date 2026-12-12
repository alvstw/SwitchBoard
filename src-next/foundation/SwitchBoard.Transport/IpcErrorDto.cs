using SwitchBoard.Kernel;

namespace SwitchBoard.Transport;

/// <summary>
/// Concrete wire-serializable error DTO at the IPC boundary (Native AOT clean).
/// </summary>
public sealed record IpcErrorDto(ErrorCode Code, string Message, string? Detail = null)
{
    public static IpcErrorDto FromError(Error error)
    {
        ArgumentNullException.ThrowIfNull(error);
        return new IpcErrorDto(error.Code, error.Message, error.Detail);
    }

    public Error ToError() => Code switch
    {
        ErrorCode.InvalidValue => new InvalidValueError(Message, Detail),
        ErrorCode.BusinessRule => new BusinessRuleError(Message, Detail),
        ErrorCode.NotFound => new NotFoundError(Message, Detail),
        ErrorCode.Unauthorized => new UnauthorizedError(Message, Detail),
        ErrorCode.Forbidden => new ForbiddenError(Message, Detail),
        ErrorCode.Conflict => new ConflictError(Message, Detail),
        ErrorCode.Timeout => new TimeoutError(Message, Detail),
        ErrorCode.Unavailable => new UnavailableError(Message, Detail),
        ErrorCode.ValidationFailed => new ValidationFailedError(Message, Detail),
        ErrorCode.ProtocolViolation => new ProtocolViolationError(Message, Detail),
        ErrorCode.SecurityViolation => new SecurityViolationError(Message, Detail),
        _ => new InternalError(Message, Detail),
    };
}
