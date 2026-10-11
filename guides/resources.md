# What SwitchBoard Makes On A Mac

Read this when your change creates, keeps, grows, or removes anything on an installed Mac or in the store: a file, a directory, a job, an account, a log, a table, a row.

- **What SwitchBoard makes, it manages.** Everything it creates on an installed system is listed where it is
  made, in the installer's layout or in the owner's `Persistence` project, with who makes it, who may read
  it, and what removes it. Something another tool shares is the exception: it is named as shared, used as
  lightly as it can be, and never removed.
- **What is its own and no longer used is deleted**, in the step that stops using it: a release older than the
  one before, an identity that was replaced, a socket left by a process that is gone, a scratch directory.
  `plan` shows a deletion before it is done, and it is done only to what SwitchBoard alone made.
- **What grows has a window and a cap.** A log, an audit trail, a history, a table that gains rows: each has a
  retention period or a rolling window, and a cap on its size, as named values in the code that a test holds.
  What was dropped is counted and said. Nothing grows until the disk decides.
- **A limit on what grows is the model's.** A retention is a value of the owner's model, in the context whose
  rows it bounds, and the rule that decides what goes is its own: pure, and handed the instant. Its default
  and its range are limits in `Contracts`. A setting chooses within the range, a value outside it stops the
  program from starting, and no setting removes a limit. In doubt, a thing is kept: what is exactly at a
  limit stays.
- **Trimming is a message the owner sends to itself**, handled in `Application`. It is maintenance and not a
  control action: it is no control command, and it leaves no audit entry. The program that stays up hosts it
  through a port in `Abstractions`, once as it starts and then once a day, on one timer that wakes for nothing
  else. A command that runs and ends trims nothing.
- **What else the store needs every day is done in that step**, on that timer, as a message of the same kind
  sent after the trim: the audit trail's chain is verified as the trim left it. A store that refused the trim
  is not asked for the next thing as well; the step is said once and tried again the next day, whole.
- **A day with nothing to remove costs a reading and writes nothing**: not a row, not a line in the log. What
  goes, goes in one statement, found through an index: dead access tokens by their primary key, and audit
  entries by their number, which is not their key and has a unique index of its own. When something went,
  the log says how much in one line, and the store's journal is cut back, because it keeps the size of the
  largest piece of work it carried. The walk that verifies the audit trail reads every entry it holds, one
  at a time, along that index, and writes nothing.
- **What is dropped leaves what is kept checkable.** Audit entries are chained, so the link of the last one
  dropped is kept: one row, written under the store's write lock in the same step as the entries go.
- **What was dropped is read from the store where the store knows it**, and not from a count kept beside it,
  which a failure halfway could leave behind the truth. The audit trail's entries are numbered without a gap
  and a number is never used twice, so the number of the oldest entry held says how many went before it. A
  test holds that the numbering is so, on a real store.
- **The numbering is the trail's, and the store generates none of it.** The step that appends an entry gives
  it its number, one more than the last number given, under the store's write lock, and keeps the last
  number given in a row of its own, written in that step: both are written, or neither. So the numbering
  goes on after a trim that left the trail empty, the newest entries being taken out shows, and no table has
  to stay as it was made for the numbering's sake. That row is input like the rest of the store: where it
  says too little or nothing, the next number is one more than the greatest the store shows anywhere.
- **A store that is replaced and not migrated gets a new file name**, in `SwitchBoardStorage.DatabaseFileName`:
  today `switchboard-2.db`, the second store there has been. An earlier release, gone back to, then never
  opens a store it does not know, and no release opens an earlier one's. The earlier file is SwitchBoard's
  own and no longer used; deleting it is the installer's, in the step that installs the release which stops
  using it. A test holds that a program leaves an earlier store beside its own as it found it.
- **A trim that the store refuses is a failure handed back, not thrown.** It is said once and tried again the
  next day, and it never stops the program that hosts it. That it is said once is why it is a value, and why
  the upkeep's statements go to the store directly: the bus writes a line of its own for a handler that
  throws, and EF Core writes lines of its own for a statement that fails.
- **Make and own before sharing.** Its own directory, its own accounts, its own labels, its own name, its own
  table prefix, its own log files. A shared thing, a system directory, a system facility, an account's own
  store, is used only where there is no other way, and the reason is written beside the use.
- **Removing follows the same list.** `uninstall` removes what is SwitchBoard's own, says what it leaves
  because it is shared or another's, and says how whoever owns the rest removes it.
- What a tool makes while building or checking, a scratch directory, a throwaway release,
  the tool deletes itself. A release that is kept is the owner's decision.
- `AGENTS.md` is never in a release, in any form. The release verification refuses a release that holds it or
  names it, and a test refuses the same of everything a release is made from.
- Every thing made today, with what it is held to and what is still missing, is in `local/design/resources.md`.
