# Performance

Read this when you write or change an important system-level component: something that runs for as long as the Mac is up, sits on the path of every request, or runs as root. Today that is the daemon and what it hosts, the network monitor and its probes, the reading of this Mac's posture and of its routes, the web gateway, and the store.

- **Say what it may cost, and hold it.** A component of this kind has a budget in its design: what it costs
  while nothing is happening, how much memory it may hold, how many requests it sends, and how long a call may
  take. Each number is held by a test or by a measurement that is kept, not by a remark.
- **Measure before and after.** A change made for speed comes with the number that showed the need and the
  number that shows the gain, both taken on the built program. A claim about performance without a
  measurement is not made, here or in a record.
- **Idle costs nothing.** With nothing to do, it sleeps until the next thing is due or something arrives. No
  loop turns without a reason, no timer is shorter than what it waits for, and nothing is asked more often
  than its answer can change.
- **Read and write as little as you can.** On a Mac that is otherwise idle, I/O is the cost that is felt: a
  write wakes the disk, and a store that is written every few seconds never rests. Keep in memory what can be
  made again. Write a batch and not each item, when something changed and not on a timer. Read once what does
  not change. **Where the data is not critical, a little of it may be lost to save a write**: when a token was
  last used, a count, a sample, a history that is only for looking at. For each such thing say what may be
  lost and how much, as a named value that a test holds. What must not be lost is still written when it
  happens: a token, an audit entry, a mode someone set, anything a person was told is done.
- **Everything it keeps has a cap**: a history, a queue, a cache, a buffer, a list read from another process.
  The cap is a named constant, and a test reaches it.
- **Never block a thread on I/O.** Asynchronous all the way: no `.Result`, no `.Wait()`, no sleep on a thread.
  Every wait has a deadline and takes the caller's cancellation token.
- **Wait for independent things together, and bound how many.** Requests that do not depend on each other are
  sent at once, up to a limit that is a named constant. One slow answer does not hold the others back, and
  one fast failure does not cancel them.
- **On a path that runs for every request, every turn of a loop, or every answer, do little and do nothing
  twice.** Work out once what does not change. Do not build a collection to read one value from it, and do not
  format a message that will not be written.
- **Read on a clock what a person changes by hand, and answer from memory.** This Mac's posture is read once
  as the daemon starts and then every fifteen minutes, on one timer, and a question about it is answered from
  what was last read: asking costs no call into macOS and no file. Each source has five seconds, and one that
  hangs holds one thread and is not asked again on top of itself.
- **This Mac's own routes are read on a clock of their own, and answered from memory.** Once as the daemon
  starts and then every thirty seconds, on one timer, whatever the recovery mode: a route that a lease brings
  arrives when nobody is looking. A reading is one call into the kernel, four questions to the system's
  configuration, two for the lease and two for the router the system resolved, and one to the engine for
  its tunnel's device; a question about the routes costs none of them. The source has five seconds, and the
  engine five, each on one timer; a source that hangs holds one thread and is not asked again on top of
  itself. Between two readings one timer is waited on and nothing else. The table that is asked for, the
  routes that are taken, the changes and the networks that are kept each have a cap, a named constant that
  a test reaches, and the rules do not compare a route with every route of the tunnel's: at the cap a table
  is read and surveyed in a small part of a second, which two tests measure.
- **Log what changed, not what is.** Something that is asked every few seconds says what is wrong with it
  once, until it changes.
- **Reuse what is expensive to make**, a client, a handler, a parsed value, except where a rule says not to. A
  probe keeps no connection, because one kept from before would answer for a path that has since broken.
- **A small program starts fast and stays small.** When how a program is published changes, its size, its
  start, and its memory are measured again, and the numbers go in the record.
- **In the store**: one statement for a set and not one for each member, an index for every query that runs
  more than once, and a transaction no longer than its use case.
- **What reads a whole table reads it a row at a time**, in the order of an index it has, and keeps none of
  it: its memory does not grow with the table. How long it may take at the table's cap is a named value, and
  a test measures it on a real file. The walk that verifies the audit trail is the one there is.
- **Speed never buys back a rule.** Where performance and a security boundary, a deadline, or a check pull
  apart, the rule wins, and the design says what that costs.
