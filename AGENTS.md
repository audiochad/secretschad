# Contributor guide

Read `docs/spec.md` first. The spec is the contract; change it in the same PR as any behavior change.

## Layout

- `crates/core`: `secrets-core`. All cryptography, encodings and validation. `no_std` + `alloc`, no I/O.
- `crates/server`: `secrets-server`.
- `crates/cli`: the `secrets` CLI.
- `crates/web`: the web app (Leptos CSR). Visual design is not decided yet; do not add styles.
- `crates/test-vectors`: generates and checks `docs/test-vectors/`.
- `xtask`: `cargo xtask ci` runs every check CI runs.

## Code rules

- Pure functions by default. Every side effect (clock, randomness, storage, network, filesystem, environment, process)
  is a trait, injected by the caller.
- Static dispatch: take `impl Trait` or generic parameters. Use `dyn` only with a measured reason.
- Borrow instead of own: `&str`, `&[u8]`, fixed-size arrays. Allocate only when the result must outlive the input.
- No logging. No secret, key, token or ciphertext in any error message, `Debug` output or panic.
- Key material lives in `zeroize`-on-drop types.
- No `unsafe`, `unwrap`, `expect` or `panic!` outside tests.
- No comments that repeat the code. Comment only a non-obvious reason.
- Every cryptographic format has test vectors in `docs/test-vectors/`.

## Tests

- Tests are fast, independent and run in parallel (`cargo nextest run`). No shared state, no sleeps, no network, no
  fixed ports, no real clock or randomness: inject fakes.
- Property tests (`proptest`) for parsers and encoders.

## Checks

```sh
cargo xtask ci          # fmt, clippy (native + wasm), tests, doctests, cargo-deny
cargo xtask test        # tests only
```
