# Mixed-version tests (0.5)

The released 0.5.0 core (`ligus-core` at the `v0.5.0` tag) against this
checkout:

- `rules5.rs`:
  - a rules-4 log, including a teammate's device posting a reply as the
    chat creator's Ligus, folds the same on 0.5.0 and on this core: every
    verdict, and the chat's messages;
  - a workspace founded on rules 5, or switched to it by an Owner, is
    read-only on 0.5.0, and nothing before the switch folds differently;
    after it, this core refuses a reply as Ligus from anyone but the chat
    creator's devices.

```sh
cargo test --manifest-path compat/v05/Cargo.toml
```
