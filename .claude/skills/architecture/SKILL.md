---
name: architecture
description: Answer how Vigil is built, where a feature or behaviour lives, how a request flows, what the server stores or what a platform enforces. Use before claiming Vigil does or does not do something, when starting work in an unfamiliar area, and when deciding where a change goes.
---

# Vigil architecture

1. Pick the page that answers the question, and stop when it is answered.

   | Question | Read |
   | --- | --- |
   | What are the parts? Where does a change go? | `ARCHITECTURE.md` |
   | Does Vigil do X? | `docs/architecture/features.md` |
   | What is on the wire, and what is signed? | `docs/architecture/protocol.md` |
   | Who holds which key, and what can it authorize? | `docs/architecture/trust-and-keys.md` |
   | Which routes and tables exist, and how is each route authenticated? | `docs/architecture/server.md` |
   | What enforces filtering on a platform? | `docs/architecture/platforms.md` |
   | How do I run it? | `docs/dev-onboarding.md`, `docs/demo.md`, `make help` |

2. For "does Vigil do X", find the `F-` line in `docs/architecture/features.md` and read its status
   and notes. `Partial` often means the code exists but no shipped binary or client calls it. Do not
   report that as working. Hardening guides in `docs/` and doc comments can describe intent.

3. Confirm the claim in code before stating it.

   - Find the definition, then search for callers outside its own module and tests:
     `grep -rn 'name_of_function' crates shims browser-ext/src web/src`
   - For a server behaviour, start at `build_router` in `crates/vigil-server/src/api.rs` and follow
     the handler. For scheduled work, start at `crates/vigil-server/src/main.rs`.
   - For the Linux client, start at `crates/vigil-daemon/src/main.rs` and follow `DaemonAgent` in
     `crates/vigil-daemon/src/agent.rs`.
   - For Apple and Android, check that the shim in `shims/` calls the `vigil-ffi` function and is
     itself reachable from an app.
   - A test proves the function behaves, not that anything runs it.

4. Answer with the file and function each claim came from. Say plainly what you could not confirm.

5. If a page and the code disagree, the code is right. Fix the page in the same change, or report the
   disagreement if the task is only a question.
