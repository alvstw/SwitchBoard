# The User

Read this when you write anything a person reads or operates: a page of the dashboard, a command's output, an error, a log line, a release document.

SwitchBoard is used by engineers. Everything a person reads or operates is designed for that reader: the
dashboard, a command's output, an error, a release document; its words, its order, and what it shows first.

- **Say the exact thing.** The real name, identifier, unit, and number. Do not turn a state into a friendlier
  word, and do not round a value the reader may act on.
- **One name for one thing, on each side of the API.** The API and the command line use the model's words in
  the same structure, so that knowing one is knowing the other. The dashboard and the documents use the
  person's words for what they offer, and show a value the API gave exactly as it came. `guides/frontend.md`.
- **Organise the API and the command line by how the system is built**: the module, then the feature, then the
  thing. **Organise the dashboard and a document by what a person comes to do.** Neither is a tour.
- **Disclose progressively.** The summary first, then the detail, then the evidence, then the raw value, each
  one step from the last. Nothing is hidden; it is folded.
- **Show the way without the interface.** Beside an action stands the command or the call that does the same.
- **A failure says what was met, where, and what can be done**, in that order, with its kind as the daemon
  names it.
- **The `switchboard` command is concise.** A word's description is one short sentence. What a word prints is
  the answer, and then what the person has to do, if anything. It does not explain how SwitchBoard is built,
  repeat what `--help` or a document says, or state a rule nobody asked about. A refusal says what was refused
  and what to do instead, in a line or two. What is exact stays exact: a name, a value, an identifier.
- **Keyboard first on the dashboard.** Every action is reachable without a pointer.
- None of this loosens a security rule. A secret is still never shown, and what the daemon or the engine
  reports is still text.
