using CSharpFunctionalExtensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Time.Testing;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Abstractions.Storage;
using SwitchBoard.Platform.Application.Storage;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Tests.Fakes;

namespace SwitchBoard.Platform.Tests.Storage;

public sealed class StoreTrimmerTests
{
    private static readonly TimeSpan Second = TimeSpan.FromSeconds(1);

    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 10, 10, 8, 0, 0, TimeSpan.Zero));
    private readonly RecordingLogger<StoreTrimmer> _log = new();
    private readonly List<CancellationToken> _trims = [];

    /// <summary>What each trim answers, by its number, counted from one. A trim that is not named succeeds and removes nothing.</summary>
    private readonly Dictionary<int, Func<Result<StoreTrimSummary, Error>>> _answers = [];

    /// <summary>The token each verification of the audit trail was asked for with, in the order they were asked.</summary>
    private readonly List<CancellationToken> _walks = [];

    /// <summary>What each verification answers, by its number, counted from one. One that is not named finds the trail intact.</summary>
    private readonly Dictionary<int, Func<Result<AuditIntegrityDto, Error>>> _found = [];

    /// <summary>What was asked of the store, in the order it was asked.</summary>
    private readonly List<string> _asked = [];

    private StoreTrimmer Trimmer() => new(
        cancellation =>
        {
            int number;
            lock (_trims)
            {
                _trims.Add(cancellation);
                _asked.Add("trim");
                number = _trims.Count;
            }

            return Task.FromResult(_answers.TryGetValue(number, out var answer) ? answer() : StoreTrimSummary.Nothing);
        },
        cancellation =>
        {
            int number;
            lock (_trims)
            {
                _walks.Add(cancellation);
                _asked.Add("verify");
                number = _walks.Count;
            }

            return Task.FromResult(_found.TryGetValue(number, out var found) ? found() : new AuditIntegrityDto(Intact: true, _time.GetUtcNow(), EntriesChecked: 0, FirstBreak: null));
        },
        _time,
        _log);

    private int Walks
    {
        get
        {
            lock (_trims)
            {
                return _walks.Count;
            }
        }
    }

    private string Asked
    {
        get
        {
            lock (_trims)
            {
                return string.Join(", ", _asked);
            }
        }
    }

    // A verification follows its trim on whichever thread the trim ended on, so it is waited for as a trim is.
    private async Task UntilWalksAsync(int count)
    {
        for (var waited = 0; Walks < count && waited < 5000; waited += 5)
        {
            await Task.Delay(TimeSpan.FromMilliseconds(5));
        }

        await Task.Delay(TimeSpan.FromMilliseconds(50));
        Assert.Equal(count, Walks);
    }

    private int Trims
    {
        get
        {
            lock (_trims)
            {
                return _trims.Count;
            }
        }
    }

    // The clock is the test's: the trimmer gets on only when the test moves it. What follows a move runs on
    // whichever thread the timer hands it to, so it is waited for; that it did not happen is given a moment.
    private async Task UntilTrimsAsync(int count)
    {
        for (var waited = 0; Trims < count && waited < 5000; waited += 5)
        {
            await Task.Delay(TimeSpan.FromMilliseconds(5));
        }

        await Task.Delay(TimeSpan.FromMilliseconds(50));
        Assert.Equal(count, Trims);
    }

    [Fact]
    public void A_trim_is_due_once_a_day()
    {
        Assert.Equal(TimeSpan.FromDays(1), StoreTrimmer.Every);
    }

    [Fact]
    public async Task It_trims_as_it_starts_and_again_a_day_later_and_not_in_between()
    {
        using var stopping = new CancellationTokenSource();

        var running = Trimmer().RunAsync(stopping.Token);
        await UntilTrimsAsync(1);

        // Through the whole day, an hour at a time, and to the last second of it: nothing.
        for (var hour = 1; hour <= 23; hour++)
        {
            _time.Advance(TimeSpan.FromHours(1));
        }

        _time.Advance(TimeSpan.FromHours(1) - Second);
        await UntilTrimsAsync(1);

        _time.Advance(Second);
        await UntilTrimsAsync(2);

        // The next one is a day after that one, not a day after the first was due.
        _time.Advance(StoreTrimmer.Every - Second);
        await UntilTrimsAsync(2);
        _time.Advance(Second);
        await UntilTrimsAsync(3);

        Assert.False(running.IsCompleted);
        Assert.Empty(_log.Lines);

        await stopping.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(30));
    }

    // Moving the clock far ahead in one step is one trim, not one for each day that went by: the wait is begun
    // when a trim ends.
    [Fact]
    public async Task A_long_time_gone_by_at_once_is_one_trim()
    {
        using var stopping = new CancellationTokenSource();
        var running = Trimmer().RunAsync(stopping.Token);
        await UntilTrimsAsync(1);

        _time.Advance(TimeSpan.FromDays(400));
        await UntilTrimsAsync(2);

        await stopping.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(30));
    }

    [Fact]
    public async Task A_trim_that_fails_is_said_once_and_tried_again_a_day_later_and_no_sooner()
    {
        _answers[1] = () => new StoreUnavailableError("The audit trail was not trimmed: the store is held by something else, and did not come free in time (SQLite result code 5).");
        using var stopping = new CancellationTokenSource();

        var running = Trimmer().RunAsync(stopping.Token);
        await UntilTrimsAsync(1);

        var (level, line, exception) = Assert.Single(_log.Lines);
        Assert.Equal(LogLevel.Warning, level);
        Assert.Null(exception);
        Assert.Equal(
            "The store was not trimmed, or not all of it: The audit trail was not trimmed: the store is held by something else, "
            + "and did not come free in time (SQLite result code 5). It is tried again in 24 hours.",
            line);

        _time.Advance(StoreTrimmer.Every - Second);
        await UntilTrimsAsync(1);
        Assert.False(running.IsCompleted);

        _time.Advance(Second);
        await UntilTrimsAsync(2);

        // The second one succeeded, and a trim that succeeds says nothing here.
        Assert.Single(_log.Lines);
        Assert.False(running.IsCompleted);

        await stopping.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(30));
    }

    // Whatever is the matter with a trim, the run goes on: the daemon that hosts it is not stopped by it.
    [Fact]
    public async Task A_trim_that_throws_is_said_once_and_does_not_end_the_run()
    {
        var defect = new InvalidOperationException("A defect in the trim.");
        _answers[1] = () => throw defect;
        _answers[2] = () => throw new TimeoutException("Another one.");
        using var stopping = new CancellationTokenSource();

        var running = Trimmer().RunAsync(stopping.Token);
        await UntilTrimsAsync(1);

        var (level, _, exception) = Assert.Single(_log.Lines);
        Assert.Equal(LogLevel.Error, level);
        Assert.Same(defect, exception);
        Assert.False(running.IsCompleted);

        _time.Advance(StoreTrimmer.Every);
        await UntilTrimsAsync(2);
        Assert.Equal(2, _log.Lines.Count);

        _time.Advance(StoreTrimmer.Every);
        await UntilTrimsAsync(3);
        Assert.Equal(2, _log.Lines.Count);
        Assert.False(running.IsCompleted);

        await stopping.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(30));
    }

    // A trim that was interrupted for some reason of its own, with the program still running, is a failure
    // like any other: it is said, and the run goes on.
    [Fact]
    public async Task A_trim_that_was_cancelled_while_the_program_runs_does_not_end_the_run()
    {
        _answers[1] = () => throw new OperationCanceledException("Given up on.");
        using var stopping = new CancellationTokenSource();

        var running = Trimmer().RunAsync(stopping.Token);
        await UntilTrimsAsync(1);

        Assert.Equal(LogLevel.Error, Assert.Single(_log.Lines).Level);
        Assert.False(running.IsCompleted);

        await stopping.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(30));
    }

    [Fact]
    public async Task It_stops_when_it_is_told_to_while_it_waits_and_says_nothing()
    {
        using var stopping = new CancellationTokenSource();
        var running = Trimmer().RunAsync(stopping.Token);
        await UntilTrimsAsync(1);

        await stopping.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(30));

        Assert.True(running.IsCompletedSuccessfully);
        Assert.Empty(_log.Lines);

        // And the day after, nothing: it is gone.
        _time.Advance(StoreTrimmer.Every);
        await UntilTrimsAsync(1);
    }

    [Fact]
    public async Task Told_to_stop_before_it_started_it_trims_nothing()
    {
        using var stopping = new CancellationTokenSource();
        await stopping.CancelAsync();

        await Trimmer().RunAsync(stopping.Token).WaitAsync(TimeSpan.FromSeconds(30));

        Assert.Equal(0, Trims);
        Assert.Empty(_log.Lines);
    }

    // A trim that is stopped by the program stopping is not a failure to be said.
    [Fact]
    public async Task A_trim_that_the_stopping_program_interrupted_is_not_said_as_a_failure()
    {
        using var stopping = new CancellationTokenSource();
        _answers[1] = () =>
        {
            stopping.Cancel();
            throw new OperationCanceledException(stopping.Token);
        };

        await Trimmer().RunAsync(stopping.Token).WaitAsync(TimeSpan.FromSeconds(30));

        Assert.Equal(1, Trims);
        Assert.Empty(_log.Lines);
    }

    // The trim is handed the token that stops the program, so that a trim in progress ends with it.
    [Fact]
    public async Task Each_trim_is_handed_the_token_that_stops_the_program()
    {
        using var stopping = new CancellationTokenSource();
        var running = Trimmer().RunAsync(stopping.Token);
        await UntilTrimsAsync(1);

        Assert.Equal(stopping.Token, Assert.Single(_trims));

        await stopping.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(30));
    }

    // ---- the audit trail is verified in the step that trims ------------------------------------------------------

    // One step, on the one timer: the trail is walked after it was trimmed, so what is verified is what is kept,
    // and nothing wakes for the verification by itself.
    [Fact]
    public async Task The_trail_is_verified_after_each_trim_in_the_same_step_and_at_no_other_time()
    {
        using var stopping = new CancellationTokenSource();

        var running = Trimmer().RunAsync(stopping.Token);
        await UntilTrimsAsync(1);
        await UntilWalksAsync(1);
        Assert.Equal("trim, verify", Asked);

        _time.Advance(StoreTrimmer.Every - Second);
        await UntilTrimsAsync(1);
        await UntilWalksAsync(1);

        _time.Advance(Second);
        await UntilTrimsAsync(2);
        await UntilWalksAsync(2);
        Assert.Equal("trim, verify, trim, verify", Asked);

        // A trail that verifies, and one that does not, are both answers: this part says neither.
        Assert.Empty(_log.Lines);
        Assert.Equal(stopping.Token, _walks[0]);

        await stopping.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(30));
    }

    // SECURITY INVARIANT: a trail that does not verify is evidence, not an outage. The answer is the handler's
    // to say and to keep; the run goes on, and so does the program that hosts it.
    [Fact]
    public async Task A_trail_that_does_not_verify_does_not_end_the_run_and_is_not_said_here()
    {
        _found[1] = () => new AuditIntegrityDto(Intact: false, _time.GetUtcNow(), EntriesChecked: 56, new AuditBreakDto(57, AuditBreakKind.Altered));
        using var stopping = new CancellationTokenSource();

        var running = Trimmer().RunAsync(stopping.Token);
        await UntilWalksAsync(1);

        Assert.Empty(_log.Lines);
        Assert.False(running.IsCompleted);

        _time.Advance(StoreTrimmer.Every);
        await UntilTrimsAsync(2);
        await UntilWalksAsync(2);
        Assert.False(running.IsCompleted);

        await stopping.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(30));
    }

    // A store that refuses the trim is not asked for the walk as well: what holds one holds the other, and the
    // step is said once.
    [Fact]
    public async Task A_store_that_refused_the_trim_is_not_asked_to_verify_the_trail_until_the_next_day()
    {
        _answers[1] = () => new StoreUnavailableError("The audit trail was not trimmed: the store refused (SQLite result code 1).");
        _answers[2] = () => throw new InvalidOperationException("A defect in the trim.");
        using var stopping = new CancellationTokenSource();

        var running = Trimmer().RunAsync(stopping.Token);
        await UntilTrimsAsync(1);
        await UntilWalksAsync(0);
        Assert.Single(_log.Lines);

        _time.Advance(StoreTrimmer.Every);
        await UntilTrimsAsync(2);
        await UntilWalksAsync(0);
        Assert.Equal(2, _log.Lines.Count);

        _time.Advance(StoreTrimmer.Every);
        await UntilTrimsAsync(3);
        await UntilWalksAsync(1);
        Assert.Equal("trim, trim, trim, verify", Asked);
        Assert.Equal(2, _log.Lines.Count);

        await stopping.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(30));
    }

    [Fact]
    public async Task A_verification_that_the_store_refused_is_said_once_and_tried_again_a_day_later()
    {
        _found[1] = () => new StoreUnavailableError("The audit trail was not verified: the store refused (SQLite result code 1).");
        using var stopping = new CancellationTokenSource();

        var running = Trimmer().RunAsync(stopping.Token);
        await UntilWalksAsync(1);

        var (level, line, exception) = Assert.Single(_log.Lines);
        Assert.Equal(LogLevel.Warning, level);
        Assert.Null(exception);
        Assert.Equal(
            "The audit trail was not verified: The audit trail was not verified: the store refused (SQLite result code 1). It is tried again in 24 hours.",
            line);
        Assert.False(running.IsCompleted);

        _time.Advance(StoreTrimmer.Every - Second);
        await UntilWalksAsync(1);
        _time.Advance(Second);
        await UntilWalksAsync(2);
        Assert.Single(_log.Lines);

        await stopping.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(30));
    }

    [Fact]
    public async Task A_verification_that_throws_is_said_once_and_does_not_end_the_run()
    {
        var defect = new InvalidOperationException("A defect in the walk.");
        _found[1] = () => throw defect;
        _found[2] = () => throw new OperationCanceledException("Given up on.");
        using var stopping = new CancellationTokenSource();

        var running = Trimmer().RunAsync(stopping.Token);
        await UntilWalksAsync(1);

        var (level, _, exception) = Assert.Single(_log.Lines);
        Assert.Equal(LogLevel.Error, level);
        Assert.Same(defect, exception);
        Assert.False(running.IsCompleted);

        _time.Advance(StoreTrimmer.Every);
        await UntilWalksAsync(2);
        Assert.Equal(2, _log.Lines.Count);
        Assert.False(running.IsCompleted);

        _time.Advance(StoreTrimmer.Every);
        await UntilTrimsAsync(3);
        await UntilWalksAsync(3);
        Assert.Equal(2, _log.Lines.Count);

        await stopping.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(30));
    }

    [Fact]
    public async Task A_verification_that_the_stopping_program_interrupted_is_not_said_as_a_failure()
    {
        using var stopping = new CancellationTokenSource();
        _found[1] = () =>
        {
            stopping.Cancel();
            throw new OperationCanceledException(stopping.Token);
        };

        await Trimmer().RunAsync(stopping.Token).WaitAsync(TimeSpan.FromSeconds(30));

        Assert.Equal((1, 1), (Trims, Walks));
        Assert.Empty(_log.Lines);
    }
}
