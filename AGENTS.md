# Agent rules

## Control protocol version

`PROTOCOL_VERSION` in `src/control.rs` is fixed at `1`.

- Do not change it unless the user explicitly commands the protocol version to change.
- Adding, removing, or changing control requests or responses is not, by itself, a reason to bump it.
- A bug fix, refactor, or feature in the control channel must keep the version at `1`.
- If the user explicitly commands a change, update every reference together: `src/control.rs`, `ARCHITECTURE.md`, and the black-box expectation in `tests/cli.rs`.

## Commits

Only commit when asked. Inspect `git status`, `git diff`, and `git diff --cached`
first to review unstaged and staged changes and avoid including unrelated changes;
one logical change per commit, and recommend splitting unrelated changes.

- [Conventional Commits 1.0.0](https://www.conventionalcommits.org/en/v1.0.0/): `<type>[(<scope>)][!]: <description>`.
- Types: feat, fix, docs, style, refactor, perf, test, build, ci, chore,
  revert. Use `fix` for security fixes.
- Description: imperative, lowercase, no final period. Scopes seen in history:
  `lease`, `control`, `dhxtool`.
- Add a body only when it helps (what and why, wrapped near 72 columns). Mark
  breaking changes with `!` and/or a `BREAKING CHANGE:` footer.
- Final line, after one blank line:
  `Assisted-by: <vendor> <model name> <version> <variant>`
  Use only details you actually know; omit unknown version or variant.

