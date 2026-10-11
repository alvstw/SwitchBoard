using CSharpFunctionalExtensions;
using Microsoft.AspNetCore.Http.HttpResults;
using SwitchBoard.Kernel.Results;

namespace SwitchBoard.Daemon.Http;

/// <summary>Turns what the application answered into an HTTP response.</summary>
internal static class ResultExtensions
{
    /// <summary>A success becomes 200 with the value; a failure becomes a problem response chosen by the error's type.</summary>
    public static Results<Ok<TResponse>, ProblemHttpResult> ToHttpResult<TResponse>(this Result<TResponse, Error> result) =>
        result.TryGetValue(out var value, out var error) ? TypedResults.Ok(value) : error.ToProblem();

    public static async Task<Results<Ok<TResponse>, ProblemHttpResult>> ToHttpResult<TResponse>(
        this Task<Result<TResponse, Error>> result) =>
        (await result).ToHttpResult();

    /// <summary>
    /// Maps an error to a problem response. The detail is the error's own message: errors are authored by
    /// SwitchBoard, so they are safe to return to an authenticated caller.
    /// </summary>
    public static ProblemHttpResult ToProblem(this Error error)
    {
        var (status, title) = error switch
        {
            InvalidValueError => (StatusCodes.Status400BadRequest, "The request contains an invalid value."),
            UnauthenticatedError => (StatusCodes.Status401Unauthorized, "The request is not authenticated."),
            NotFoundError => (StatusCodes.Status404NotFound, "The resource was not found."),
            BusinessRuleError => (StatusCodes.Status409Conflict, "The request is not allowed in the current state."),
            UnavailableError => (StatusCodes.Status503ServiceUnavailable, "The engine is unavailable."),
            _ => (StatusCodes.Status500InternalServerError, "The request could not be completed."),
        };

        return TypedResults.Problem(detail: error.Message, statusCode: status, title: title);
    }
}
