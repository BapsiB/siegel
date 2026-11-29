# Siegel two-server OPRF PoC: build plan

Source of truth: the spec "Siegel matching proof of concept: technical specification"
(https://claude.ai/artifact/XX3jqHRDWvEncTuxCDx6LX). This plan builds exactly that, nothing more.
Every step ends with a check. Do not start a step until the previous step's check passes.

## Facts verified before writing this plan (2026-11-29)

Checked against the `voprf` 0.5.0 source and this machine:

- Toolchain here: Rust 1.94.1. `voprf` 0.5.0 needs 1.65+.
- `voprf` default features pull in `serde`. Use `default-features = false, features = ["ristretto255-ciphersuite"]`.
- API: `OprfClient::<Ristretto255>::blind(input, &mut rng)` returns `{ state, message }`;
  `OprfServer::<Ristretto255>::new(&mut rng)`; `server.blind_evaluate(&blinded)`;
  `state.finalize(input, &evaluated)` returns 64 bytes.
- `blind` refuses empty input and input over 65,535 bytes. The `siegel-poc-v1|` prefix means `x` is never empty.
- **Pitfall 1:** `BlindedElement::deserialize` and `EvaluationElement::deserialize` read the first 32 bytes and
  **silently ignore extra bytes**. The server and the client must check that the length is exactly 32 themselves.
  The library already rejects invalid encodings and the identity element (all zeros).
- **Pitfall 2:** `voprf` 0.5 uses `rand_core` 0.6. Use `rand_core = { version = "0.6", features = ["getrandom"] }`
  and `rand_core::OsRng`. Do not use `rand` 0.9 or `rand_core` 0.9: their traits do not match and it will not compile.
- `deterministic_blind_unchecked`, which T1 needs, exists only with the `danger` feature. Put `danger` only in
  `[dev-dependencies]`. Verified: with resolver 2, `cargo tree -e features,normal -i voprf` then shows no
  `danger`, so release builds and `demo.sh` never contain it.
- RFC 9497 Appendix A.1.1 has two ristretto255-SHA512 OPRF-mode vectors. Both use Seed `a3…a3` and KeyInfo
  `74657374206b6579` ("test key").

## Decisions to confirm before step 1

- **D1: where `poc/` lives.** This folder (`research/siegel`) is empty and not a git repository. Recommended: clone
  `github.com/BapsiB/siegel` here, create the branch `poc`, and build in `poc/` (the spec recommends the main repository).
- **D2: one Cargo package with two binaries.** This replaces the spec's separate `server/` and `client/` crates.
  Reason: the tests must start the real server binary. Cargo only gives a test the path to a binary built fresh
  (`CARGO_BIN_EXE_<name>`) when that binary is in the same package. With two crates, the client tests would have to
  guess `target/debug/oprf-server`, and `cargo test -p siegel-poc` would run against a stale or missing server.
  The deliverable stays the same: two programs in one Cargo workspace.

```
poc/
  README.md
  Cargo.toml            one package "siegel-poc", two [[bin]] targets, its own [workspace]
  Cargo.lock            committed
  src/bin/oprf-server.rs
  src/bin/siegel-poc.rs
  tests/poc.rs          T1 to T6 and the helpers that start servers
  demo.sh
```

## Dependencies (complete list; anything else needs a question first)

| Crate | Where | Why |
|---|---|---|
| `voprf =0.5.0` (no default features, `ristretto255-ciphersuite`) | deps | the OPRF |
| `voprf =0.5.0` (+ `danger`) | dev-deps only | fixed blinds for T1 |
| `rand_core 0.6` (`getrandom`) | deps | `OsRng`, the operating system's random source, passed into `voprf` |
| `axum` (current 0.8.x) | deps | server's one endpoint |
| `tokio` (`rt-multi-thread`, `macros`, `net`) | deps | runtime that `axum` requires |
| `clap` 4 (`derive`) | deps | command-line flags for both binaries |
| `reqwest` (`default-features = false`, `blocking`) | deps | client HTTP. No TLS stack, because the PoC uses plain HTTP to 127.0.0.1 only |

No `hex` crate is needed: write a 3-line `to_hex` helper. The tests need no extra crates.

## Fixed interfaces (the tests depend on these, so settle them first)

**Server:** `oprf-server --name A --port 3001`

- Binds to **127.0.0.1 only**, never 0.0.0.0. `--port 0` lets the operating system pick a free port.
- The first stdout line after binding is `[A] listening on 127.0.0.1:<port>`. It is printed only once the socket is open.
- `POST /evaluate`: the body must be exactly 32 bytes and must decode as a valid `BlindedElement`; anything else
  returns `400`. A valid request returns `200`, `application/octet-stream`, and the 32-byte `EvaluationElement`.
- For every request it prints `[A] received <hex of the body>` before validating it. It prints nothing else per
  request. No request-logging middleware.
- The key is created at startup with `OprfServer::new(&mut OsRng)` and is never printed or saved.

**Client:** `siegel-poc match [--server-a URL] [--server-b URL] NAME...`

- Defaults: `http://127.0.0.1:3001` and `http://127.0.0.1:3002`. Requires at least 1 name. The HTTP timeout is 5 s.
- Computes **all** codes first and prints only when every name succeeded. If anything fails it prints only to
  stderr (`error: server B at <url>: <reason>`), prints nothing to stdout, and exits with status 1.
- Checks every response: status 200, body exactly 32 bytes, `EvaluationElement::deserialize` succeeds.
- Output format (stdout):
  ```
  1  Anna Schmidt  3f9a1c2e
  2  Anna Schmidt  3f9a1c2e
  3  Anna Schmid   b71d09aa
  equal: 1=2
  ```
  `equal:` lists each group of indices whose **full 128-character** codes are equal, separated by spaces, or
  `equal: none`. Codes are compared in full, never by the printed 8-character prefix.

## Steps

### Step 0: set up the repository (after D1)
1. Clone the repository and create branch `poc`. Create `poc/` with `cargo init --name siegel-poc`.
2. Write `Cargo.toml` with the dependency table above, edition 2021, an empty `[workspace]`, and two `[[bin]]` entries.

**Check:** `cargo build` succeeds. `cargo tree -e features,normal -i voprf` contains no `danger`.
`cargo tree -e features -i voprf` contains `danger` (dev builds only).

### Step 1: T1, the RFC 9497 test vectors
Write `tests/poc.rs` with `t1_rfc9497_vectors`. For both vectors in Appendix A.1.1:
1. `OprfServer::<Ristretto255>::new_from_seed(seed, key_info)`. Assert that its serialized key equals `skSm`.
2. `OprfClient::deterministic_blind_unchecked(input, Ristretto255::deserialize_scalar(blind))`. Assert that
   `message.serialize()` equals `BlindedElement`.
3. `server.blind_evaluate(&message)`. Assert that it equals `EvaluationElement`.
4. `state.finalize(input, &evaluated)`. Assert that it equals `Output`.

Copy the hex values from the RFC text (https://www.rfc-editor.org/rfc/rfc9497#appendix-A.1.1) and name that URL
in a comment. Cross-check them against `voprf`'s own `src/tests/cfrg_vectors.rs`.

**Check:** `cargo test t1` passes. Change one hex digit of `Output` and confirm that T1 fails, then change it back.

### Step 2: the server
`src/bin/oprf-server.rs`, about 60 lines: parse `--name` and `--port`, create the key, bind to 127.0.0.1, print the
`listening` line, and serve `POST /evaluate` as fixed above. Put the key in `Arc<OprfServer<Ristretto255>>`.

**Check (manual):** `cargo run --bin oprf-server -- --name A --port 3001`, then:
- `head -c 31 /dev/urandom | curl -s -o /dev/null -w '%{http_code}\n' --data-binary @- localhost:3001/evaluate` prints `400`
- the same with `-c 33` prints `400`. This is Pitfall 1: without the length check it would print `200`.
- the same with `-c 32` of zeros (`head -c 32 /dev/zero`) prints `400` (identity element)
- every request appears as a `[A] received …` line

### Step 3: the client
`src/bin/siegel-poc.rs`, about 80 lines:
1. For each name, `x = b"siegel-poc-v1|" + name.as_bytes()`.
2. Run the six steps in spec section 3 with a fresh `OsRng` blind on every `blind` call. Send to A, finalize to get
   `y`, blind `y`, send to B, finalize to get `z`. Keep `y` local. Never send or print it.
3. Collect every `hex(z)`, then print as fixed above.

**Check (manual):** with A on 3001 and B on 3002, `cargo run --bin siegel-poc -- match "Anna Schmidt" "Anna Schmidt" "Anna Schmid"`
prints `equal: 1=2`.

### Step 4: test helpers, then T2 to T6
In `tests/poc.rs`:
- `start_server(name)` spawns `env!("CARGO_BIN_EXE_oprf-server")` with `--port 0` and stdout piped, then reads the
  first line to get the address. It waits for no timer: the first line arriving means the server is ready. It
  returns a guard that kills the child on drop and has `stop_and_read_log() -> String`, which kills the child and
  reads the rest of its stdout.
- `run_client(a, b, names)` runs `env!("CARGO_BIN_EXE_siegel-poc")` and returns `(exit status, stdout, stderr)`.
- Each test starts its own pair of servers on OS-chosen ports, so `cargo test` can run them in parallel.

| ID | Test | Assertion |
|---|---|---|
| T2 | `match "Anna Schmidt" "Anna Schmidt"` | exit 0, `equal: 1=2` |
| T3 | `match "Anna Schmidt" "Anna Schmid" "anna schmidt"` | exit 0, `equal: none` |
| T4 | stop B, run `match`; separately, start a new pair, stop A, run `match` | exit ≠ 0 both times, stdout empty, stderr names the server that failed |
| T5 | `match "Anna Schmidt" "Anna Schmidt"`, then read A's log | `equal: 1=2`, and A's log has exactly 2 `received` lines with different hex |
| T6 | run T2's and T3's names, then read both logs | none of these appear in either log: each name, each `x`, lowercase hex of each name, lowercase hex of each `x` |

T6 also searches for hex because the server logs in hex. Searching only for plain text would pass trivially.

**Check:** `cargo test` passes T1 to T6. Break one thing on purpose and confirm the right test fails, then undo it:
(a) the client reuses one blind for both names → T5 fails; (b) the client skips server B → T4 fails.

### Step 5: `demo.sh`
Plain POSIX shell (`#!/usr/bin/env bash`, `set -euo pipefail`; must run on macOS's bash 3.2):
1. `cargo build --release`. Stop with a clear message if port 3001 or 3002 is taken.
2. Start A and B in the background with logs in a temp directory. `trap` kills both on any exit.
3. Wait up to 10 s for each `listening` line.
4. Show T2, then T3 (headline, command, output), then stop B and show T4 (the error is expected: `|| true`, with the text "expected: no code without server B").
5. Print A's log to show it holds only random-looking hex.

**Check:** run it twice in a row on a clean checkout. It passes both times and leaves no server processes
(`pgrep oprf-server` prints nothing).

### Step 6: README section and final pass
- `poc/README.md`: one paragraph on what it is, using the spec's exact wording ("proof of concept of the two-server
  OPRF, fictitious data only"); how to run `cargo test` and `./demo.sh`; the five limits from spec section 8, word
  for word in meaning.
- Final audit against spec section 7: grep the code for names other than the fictitious test names, for any
  arithmetic on group elements, and for any print of `y` or of a name in the server. Check that `Cargo.toml` lists
  only the dependencies above.

**Done when:** `cargo test` passes T1 to T6, `./demo.sh` passes, the README section exists, and the section 7 audit is clean.
