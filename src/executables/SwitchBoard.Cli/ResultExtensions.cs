using CSharpFunctionalExtensions;
using SwitchBoard.Shared.Results;

namespace SwitchBoard.Cli;

internal static class ResultExtensions
{
    /// <summary>Keeps only whether a request succeeded, once its value has been shown to the operator.</summary>
    public static async Task<UnitResult<Error>> ToUnitResult<TValue>(this Task<Result<TValue, Error>> result) =>
        await result;
}
