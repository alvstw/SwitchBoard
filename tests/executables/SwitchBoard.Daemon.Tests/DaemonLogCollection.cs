namespace SwitchBoard.Daemon.Tests;

/// <summary>
/// Tests that read the daemon's log run one at a time, after every other test. The daemon's logger is the one
/// logger of its process, which is right for a program and wrong for a test run that hosts many daemons at
/// once: the last daemon to start takes the lines of all of them. Alone, a daemon's log is its own.
/// </summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class DaemonLogCollection
{
    public const string Name = "The daemon's log";
}
