# Architecture Documentation

These pages describe how Vigil works on this branch. They are written from the code. When a page and
the code disagree, the code is right and the page needs fixing in the same change.

Start with [ARCHITECTURE.md](../../ARCHITECTURE.md) for the overview.

| Page | Answers |
| --- | --- |
| [protocol.md](./protocol.md) | What goes over the wire, what is signed, and how is replay prevented? |
| [trust-and-keys.md](./trust-and-keys.md) | Who holds which key, and what can each key authorize? |
| [server.md](./server.md) | What does the server store, and how is each route authenticated? |
| [private-data.md](./private-data.md) | What can the operator of the server read, and what is meant to become private? |
| [platforms.md](./platforms.md) | What enforces filtering on each platform, and how is it built? |
| [features.md](./features.md) | Is a given feature implemented, partial or planned? |

## Conventions

- "Today" marks behaviour that an open issue plans to change. The issue number follows it.
- Code is cited by path, optionally with a function name. Line numbers are left out because they go
  stale.
- Feature identifiers (`F-001`) are stable. Do not renumber or reuse them.

## Terms

| Term | Meaning |
| --- | --- |
| User | The person whose devices are protected. `users` table, `usr_...` |
| Moderator | The person who signs policy and grants. Also called an ally. `mod_...` |
| Device | One enrolled client. `dev_...` |
| Policy | A signed bundle of filtering and enforcement rules. |
| Grant | A signed, time-limited exception for one device. |
| Release | A message signed by several key holders, which ends enforcement on a device. |
| Key holder | Somebody whose key a device pinned for releases. |
| Tamper event | A structured report that protection was attacked, bypassed or lost. |
| Dead-man's switch | The server check that turns missing heartbeats into an alert. |
