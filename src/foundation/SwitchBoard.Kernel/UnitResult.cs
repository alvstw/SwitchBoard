using System.Diagnostics.CodeAnalysis;

namespace SwitchBoard.Kernel;

/// <summary>
/// Zero-dependency expected-result wrapper for operations with no return payload.
/// </summary>
public readonly record struct UnitResult
{
    private readonly Error? _error;

    private UnitResult(Error? error)
    {
        IsSuccess = error is null;
        _error = error;
    }

    public bool IsSuccess { get; }

    public bool IsFailure => !IsSuccess;

    public Error Error => IsFailure
        ? _error!
        : throw new InvalidOperationException("Result succeeded; no error is present.");

    public static UnitResult Success() => new(null);

    public static UnitResult Failure(Error error)
    {
        ArgumentNullException.ThrowIfNull(error);
        return new(error);
    }

    public static UnitResult FromError(Error error) => Failure(error);

    public bool TryGetError([NotNullWhen(true)] out Error? error)
    {
        if (IsFailure)
        {
            error = _error!;
            return true;
        }

        error = null;
        return false;
    }

    public Result<TOut> Map<TOut>(Func<TOut> map)
    {
        ArgumentNullException.ThrowIfNull(map);
        return IsSuccess ? Result.Success(map()) : Result.Failure<TOut>(_error!);
    }

    public UnitResult Bind(Func<UnitResult> bind)
    {
        ArgumentNullException.ThrowIfNull(bind);
        return IsSuccess ? bind() : this;
    }

    public Result<TOut> Bind<TOut>(Func<Result<TOut>> bind)
    {
        ArgumentNullException.ThrowIfNull(bind);
        return IsSuccess ? bind() : Result.Failure<TOut>(_error!);
    }

    public static implicit operator UnitResult(Error error) => Failure(error);
}
