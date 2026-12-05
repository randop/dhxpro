# Agent rules

## Control protocol version

`PROTOCOL_VERSION` in `src/control.rs` is fixed at `1`.

- Do not change it unless the user explicitly commands the protocol version to change.
- Adding, removing, or changing control requests or responses is not, by itself, a reason to bump it.
- A bug fix, refactor, or feature in the control channel must keep the version at `1`.
- If the user explicitly commands a change, update every reference together: `src/control.rs`, `ARCHITECTURE.md`, and the black-box expectation in `tests/cli.rs`.
