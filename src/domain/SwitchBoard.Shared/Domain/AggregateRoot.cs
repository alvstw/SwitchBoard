using CSharpFunctionalExtensions;

namespace SwitchBoard.Shared.Domain;

/// <summary>
/// The single entry point to a consistency boundary. Other aggregates refer to it by identity only, and every
/// change to its state goes through its own methods, which answer with a result or an event rather than
/// throwing.
/// </summary>
public abstract class AggregateRoot<TId> : Entity<TId>
    where TId : IComparable<TId>
{
    protected AggregateRoot(TId id)
        : base(id)
    {
    }

    /// <summary>Materialization constructor reserved for the persistence layer.</summary>
    protected AggregateRoot()
    {
    }
}
