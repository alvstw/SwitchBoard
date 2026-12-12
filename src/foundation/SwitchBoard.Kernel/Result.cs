using System.Diagnostics.CodeAnalysis;

namespace SwitchBoard.Kernel;

/// <summary>
/// Zero-dependency expected-result wrapper carrying either <typeparamref name="T"/> or an <see cref="Kernel.Error"/>.
/// </summary>
public readonly record struct Result<T>
{
    private readonly T? _value;
    private readonly Error? _error;

    private Result(T value)
    {
        IsSuccess = true;
        _value = value;
        _error = null;
    }

    private Result(Error error)
    {
        ArgumentNullException.ThrowIfNull(error);
        IsSuccess = false;
        _value = default;
        _error = error;
    }

    public bool IsSuccess { get; }

    public bool IsFailure => !IsSuccess;

    public T Value => IsSuccess
        ? _value!
        : throw new InvalidOperationException($"Result failed ({_error!.Code}): {_error.Message}");

    public Error Error => IsFailure
        ? _error!
        : throw new InvalidOperationException("Result succeeded; no error is present.");

    public bool TryGetValue([MaybeNullWhen(false)] out T value)
    {
        if (IsSuccess)
        {
            value = _value!;
            return true;
        }

        value = default;
        return false;
    }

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

    public Result<TOut> Map<TOut>(Func<T, TOut> map)
    {
        ArgumentNullException.ThrowIfNull(map);
        return IsSuccess ? Result.Success(map(_value!)) : Result.Failure<TOut>(_error!);
    }

    public Result<TOut> Bind<TOut>(Func<T, Result<TOut>> bind)
    {
        ArgumentNullException.ThrowIfNull(bind);
        return IsSuccess ? bind(_value!) : Result.Failure<TOut>(_error!);
    }

    public UnitResult Bind(Func<T, UnitResult> bind)
    {
        ArgumentNullException.ThrowIfNull(bind);
        return IsSuccess ? bind(_value!) : UnitResult.Failure(_error!);
    }

    public Result<T> Ensure(Func<T, bool> predicate, Func<T, Error> errorFactory)
    {
        ArgumentNullException.ThrowIfNull(predicate);
        ArgumentNullException.ThrowIfNull(errorFactory);
        if (IsFailure)
        {
            return this;
        }

        return predicate(_value!) ? this : Result.Failure<T>(errorFactory(_value!));
    }

    public static Result<T> FromValue(T value) => new(value);

    public static Result<T> FromError(Error error) => new(error);

    public static implicit operator Result<T>(T value) => FromValue(value);

    public static implicit operator Result<T>(Error error) => FromError(error);
}

/// <summary>
/// Non-generic factories for <see cref="Result{T}"/>.
/// </summary>
public static class Result
{
    public static Result<T> Success<T>(T value) => Result<T>.FromValue(value);

    public static Result<T> Failure<T>(Error error) => Result<T>.FromError(error);
}
