# The Frontend

Read this when you work on the dashboard or on a document a user reads: a page, its navigation, a name or a word on screen, a control, the wording of a release document.

The frontend is the dashboard, in `dashboard`, and the documents a user reads. It is a different job from the
backend's, with different demands, and it is done with a different mind. The backend is judged by its design:
its boundaries, its lifecycles, what it refuses. The frontend is judged by the person in front of it. Do not
bring one job's habits to the other.

## The mind this work needs

- **Start from the person, not from the system.** What did they come to do? What must they see first to know
  whether all is well? What will they do next? A page is designed from the answers, and only then from what
  the API offers.
- **Taste is part of the work.** Order, weight, spacing, rhythm, and what is left out. A page that is correct
  and unpleasant to read is not finished. Look at it, at the sizes it is used at, before saying it is done.
- **Take the view from the person's side of the screen.** Every state of a page is designed, not only the one
  where everything answered: nothing yet, asking, refused, stale, empty, too much.
- **Understand the user.** `guides/user.md` says who they are and what follows for every word they read. That
  they are an engineer is a fact about the person. It is not a reason to show them how the source is laid out.
- **A word means what its reader takes it to mean.** Choose the word a person would use for the thing in front
  of them. A word that needs the model to be understood is the wrong word for a screen.

## The line, and what does not cross it

- **The dashboard uses the daemon's API and nothing else.** It reads no file, runs nothing, and knows nothing
  of how the daemon is built. `dashboard/src/api.ts` is the one place that knows the API's routes and shapes.
- **What a person is offered is the frontend's concept, with the frontend's name.** A feature is named for the
  person it is for. That name appears on screen and in the documents, and nowhere in the backend: not in a
  type, a route, a command word, a message, or a table. The table below has the names.
- **The backend's structure is not the dashboard's shape.** A module, an owner, a bounded context, a project,
  an aggregate, a handler: these are how the backend is built, and they are not put before a person as such.
  Pages and their order follow what a person comes to do. A page's address is the dashboard's own.
- **A value the API gave is shown exactly as it came**: a state, a kind, an identifier, a number with its unit.
  That is the user's due, `guides/user.md`, and it is not a leak: a value is something the daemon said, and a
  concept is how something is offered.
- **The frontend translates, in one place.** What a page is called and where it lives is said once, in
  `dashboard/src/lib/address.ts`. A page does not invent a second name for a thing another page has named.
- **What the API lacks is a backend change**, with its own design, finished at the API before the page is
  built on it. A route answers a question about the model that any caller could ask. It is never shaped to
  one page's layout, and the dashboard never reaches round it.
- **What the daemon or the engine reports is text.** It is never markup, never a link to follow, and never a
  thing to act on. `guides/security.md` holds on both sides of the line.

## The frontend's names

| What a person is shown | What it is | In the backend |
| --- | --- | --- |
| **Managed Network** | SwitchBoard's first feature: this Mac's network, managed, with tunnelling | The `Network` module: `/v1/network`, `switchboard network` |
| **Proxy** | An outbound proxy server configured in SwitchBoard, and its dedicated dashboard section | `Exit` (`exits` in config snapshot, `exitName` on `/v1/network/routing/delay`) |

## What stays the same

- Warnings are errors here as everywhere: `npm ci && npm run check` in `dashboard` is the frontend's gate.
- A document moves with the behaviour it describes, in the same piece of work.
- A design is settled with the owner before it is built, and for a page that means it is shown, not described.
