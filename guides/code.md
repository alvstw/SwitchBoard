# Code Conventions

Read this when you write C#: a type, an endpoint, a migration, an enum, or a new dependency.

- Always use the latest stable version when introducing a new dependency, then commit the updated lock files.
- Adopt ABP-style conventions without taking a dependency on ABP.
- Always align namespace with folder structure.
- Always generate EF migrations with CLI instead of hand-authoring them. Name one for what it does,
  `CreateRecoveryPolicy`, and never for the model's type, which would be a second class of that name.
- Read what the tool generated before keeping it. What SQLite cannot change in place, a check on a table that
  exists, a column's type, a column made required, the tool does by making the table again and copying its
  rows across. Read what each row is given for a column that is new. Nothing else is lost by it: the store
  generates nothing, so no table has anything to remember that its rows do not hold.
- The store generates no key and no number. A table's primary key is the id of what it holds, which the model
  makes: a UUID of version 7, from the clock it is handed, as `AccessTokenId.New` does. A table that holds
  one row is keyed by a constant, which the table checks. A number that puts rows in order, as an audit
  entry's does, is an ordinary column, required, unique, and checked; the step that writes the row gives it,
  under the store's write lock: `guides/resources.md`. A test holds that no table numbers its own rows.
- A migration cannot compute what the model computes: the store has no SHA-256, and an encoding is the
  model's. A value the model makes, as an audit entry's link is, is written by the model with its row, in a
  column that is required and checked from the migration that makes the table. Nothing fills one in later.
- A store whose shape is replaced, and not brought forward by a migration, is a new store under a new file
  name: `guides/resources.md`. Its tables are then made by one first migration.
- A column of the store takes whatever it is given unless the table says otherwise. Say it in the table, with
  a check, and still read the row as input.
- Always use strongly typed FastEndpoints contracts through `Endpoint<TRequest, Results<...>>`.
- Do not use string-backed enum patterns. Use strongly typed enums instead; persisted enum values are never
  renumbered.
