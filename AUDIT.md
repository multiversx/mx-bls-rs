# multiversx-bls audit — 2026-11-11

Scope: the whole repository at `cb113a0` (`multiversx-bls` 0.2.1), compared with the BLS implementation the MultiversX node runs: `mx-chain-crypto-go v1.3.3` (`signing/mcl/...`), which `mx-chain-go` links against `herumi/bls-go-binary v1.37.0`.

## Summary

The cryptographic output matches Go exactly. The problems are in the Rust wrapper around the C library: one memory-safety bug reachable from safe code, process-wide settings exposed as safe functions, a build script that fails in some workspace layouts, and no checked sign/verify API equivalent to Go's.

## Differential test against Go

A Go program running the real `mx-chain-crypto-go v1.3.3` code (`BlsSingleSigner`, `BlsMultiSignerKOSK`, key generator) produced test cases and accept/reject decisions. A Rust program replayed them through this crate, used as a path dependency.

Result: **176 checks, 0 mismatches.**

- Public keys, signatures (messages of 1 to 4096 bytes) and KOSK aggregates of 1, 2, 7, 63 and 400 signers are byte-identical, and `fast_aggregate_verify` agrees.
- Signature and public-key decoding accept and reject the same inputs: valid, identity, all-zero, all-`0xff`, non-subgroup point, truncated, extended, and flipped flag/data bits.
- Secret-key decoding agrees for 0, 1, r−1, r, all-`0xff`, 31 and 33 bytes.
- Both reject an identity signature with an identity public key, and a KOSK aggregate over the cancelling keys {P, −P} with an identity signature.

### Library provenance and version

- All five archives in `executors/` are byte-identical (SHA-256) to the `bls-go-binary v1.28.2` release.
- `mx-chain-go` resolves `bls-go-binary` to **v1.37.0**. The C headers of the two versions are ABI-compatible and the differential test found no behaviour difference, but the crate should move to v1.37.0 to match the node.

Fix: all five archives are now those of `bls-go-binary v1.37.0`, copied from the Go module (checked with `go mod verify`). All 234 Go vectors match on macOS arm64, and the key, signing and verification ones on macOS x86_64 (under Rosetta); CI runs them all on every supported platform. The x86_64 Linux and Windows archives now need `libstdc++` from GCC 11 or newer.

## Findings

| # | Severity | Status | Finding |
|---|---|---|---|
| 1 | High | Fixed | Calls into the C library before initialisation segfault in safe Rust |
| 2 | Medium | Fixed | `blsInit` failure is ignored |
| 3 | Medium | Fixed | Order-verification toggles are global, unsynchronised and misdocumented |
| 4 | Medium | Fixed | `build.rs` breaks when the crate is a workspace member in a subdirectory |
| 5 | Medium | Fixed | No checked sign/verify API matching Go |
| 6 | Low | Fixed | `G2::set_str` ignores errors and leaves a corrupted point |
| 7 | Low | Fixed | FFI declarations don't match the C header |
| 8 | Low | Fixed | Secret-key hygiene |
| 9 | Low | Fixed | Public point fields allow unchecked points |
| 10 | Low | Fixed | `aggregate(&[])` keeps a stale value |
| 11 | Info | Documented | Only the KOSK aggregation scheme is supported |
| 12 | Info | Fixed | API cleanup items |
| 13 | Medium | Fixed | Concurrent first key generation aborts the process at exit |

### 1. Calls before initialisation segfault (High)

`G1::is_zero`, `G1::is_valid`, `G2::is_zero` and `G2::is_valid` called `mclBnG1_*`/`mclBnG2_*` without `INIT.call_once(init_library)`. When one of them was the first call in a process, the process crashed with SIGSEGV (exit 139), even for `G1::default().is_zero()`. This is undefined behaviour reachable from safe code. The existing tests didn't catch it because another test always initialised the library first.

`G1::verify_signature_order` and `G2::verify_public_key_order` also skipped initialisation. Called first, their setting was silently undone when `blsInit` later ran and reset order verification to its default.

Fix: every one of these functions now initialises the library first; `tests/init.rs` runs each case in a fresh process.

### 2. `blsInit` failure is ignored (Medium)

`init()` returns `blsInit(...) == 0`, but `init_library` discards it ([src/init.rs](src/init.rs)). If initialisation fails (for example a compile-time constant mismatch with the static library), every later call runs against an uninitialised curve. Go panics in the same situation (`suiteBLS12_381.go`, `blsInit`).

Fix: `init_library` now panics with the `blsInit` return code when it is non-zero. The panic poisons the `Once`, so every later call panics too instead of running on an uninitialised curve. Checked by temporarily using a wrong compile-time constant: `blsInit returned -46047`.

### 3. Order-verification toggles (Medium)

`G1::verify_signature_order` and `G2::verify_public_key_order` are safe functions that write process-wide C state without synchronisation.

- After `verify_signature_order(false)`, `G1::from_serialized` accepts points outside the prime-order subgroup in every thread of the process (confirmed: `is_valid = true`, `is_valid_order = false`).
- Writing the flag while another thread deserialises is a data race in C.
- The README says the default is "disabled". It is **enabled**: the C header says `default 1`, and a fresh process rejects non-subgroup points.

Go never disables these checks and additionally checks `IsValidOrder()` explicitly before verifying.

Fix: both toggles are now `unsafe fn` with a `# Safety` section (no other thread may call into the crate while they run), and their docs and the README describe the process-wide effect and the correct default (enabled). `tests/init.rs` checks that a fresh process rejects a non-subgroup signature. No code outside this repository called them. This is a breaking change.

### 4. `build.rs` link path (Medium)

`cargo:rustc-link-search=native=./executors` is resolved relative to rustc's working directory, which is the workspace root for workspace members. Building the crate as a member at `vendor/bls/` fails with `could not find native static library bls384_256_arm_macos`.

Related:
- No `links = "..."` key in `Cargo.toml`, so Cargo can't detect a second crate linking the same herumi symbols.
- `("arm", "linux")` (32-bit) is mapped to the aarch64 archive; `("arm", "macos")` is not a real target.
- No `cargo:rerun-if-changed` lines, so the build script reruns on any file change.

Fix: the search path is built from `CARGO_MANIFEST_DIR`; `Cargo.toml` declares `links = "bls384_256"`; the 32-bit `arm` arms are removed; `rerun-if-changed` covers `build.rs` and `executors/`. Checked: the workspace-member layout now builds and passes its tests, an out-of-workspace path dependency still works, and a graph with two copies of the crate is rejected by Cargo.

### 5. No checked sign/verify API (Medium)

Go's `BlsSingleSigner` adds checks around the raw C calls:

- `Sign` rejects an empty message and a zero or invalid secret key.
- `Verify` rejects an empty message and signature, and requires both the public key and the signature to be non-zero, valid and in the subgroup.

The Rust API exposes only the raw calls. `SecretKey::sign` with a zero key returns the identity signature without error, and empty messages are signed and verified. Under default settings raw `verify` agreed with Go on every tested input, so this is a missing safeguard rather than a current exploit. It becomes one if order checks are disabled (finding 3).

Downstream, `mx-sdk-rs/chain/vm/src/crypto_functions_bls.rs` re-implements Go's checks itself and wraps every call in a global `BLS_MUTEX`.

Fix: added `G1::is_valid_point` / `G2::is_valid_point` (Go `IsSigValidPoint` / `IsPubKeyPointValid`), `SecretKey::sign_checked` (`BlsSingleSigner.Sign`), `G1::verify_checked` (`BlsSingleSigner.Verify`), `G1::aggregate_checked` (`BlsMultiSignerKOSK.AggregateSignatures`) and `G1::fast_aggregate_verify_checked` (`BlsMultiSignerKOSK.VerifyAggregatedSig`). Like Go, the KOSK verification does not check the public keys themselves. The raw functions are unchanged, and their docs point to the checked ones. `tests/checked.rs` covers empty messages, the zero key, identity points, and non-subgroup points with the order check switched off. The differential test, extended to the checked functions, gives 272 checks and 0 mismatches against Go.

Downstream, `mx-sdk-rs` can replace its own checks in `crypto_functions_bls.rs` with these functions.

### 6. `G2::set_str` ignores errors (Low)

The return code of `mclBnG2_setStr` is discarded ([src/g2.rs](src/g2.rs)). With invalid input the point is left partially overwritten and invalid (`is_valid = false`), and `serialize()` still succeeds on it.

Fix: `set_str` returns `Result<(), BlsError>`. It parses into a temporary and assigns only on success, so invalid input leaves the value unchanged. `tests/set_str.rs` covers a valid point and four invalid inputs (empty, non-numeric, wrong field count, not on the curve). The one downstream caller, `mx-sdk-rs` `create_public_key_from_bytes`, discards the result; its constant parses correctly (it is herumi's public-key generator), and the value is overwritten by `deserialize_g2` right after, so the call can simply be removed.

### 7. FFI declarations don't match the C header (Low)

In [src/bls_api.rs](src/bls_api.rs):

- `blsInit(int, int)` is declared with `usize` parameters.
- `mclBn_getFrByteSize` / `mclBn_getFpByteSize` return `int` but are declared to return `usize`.
- `mclBnG1_isZero`, `mclBnG1_isValid`, `mclBnG2_isZero`, `mclBnG2_isValid` return `int` but are declared to return `u8`.
- `blsSecretKeySetByCSPRNG` returns `int` (0 on success) but is declared to return nothing.

This works on current 64-bit little-endian ABIs but is undefined behaviour in Rust. Use `std::ffi::c_int`.

Fix: every declaration in `src/bls_api.rs` was checked against `bls.h` and `bn.h`. C `int` is now `c_int` and `char *` is `c_char`; `mclSize` stays `usize` (it is `size_t`). Byte sizes go through a `byte_size` helper that panics on a negative value. `set_by_csprng` now checks the `blsSecretKeySetByCSPRNG` result and panics if the random source fails. The differential test still gives 272 checks and 0 mismatches.

### 8. Secret-key hygiene (Low)

`SecretKey` derives `Copy` and `Debug` (printing the key's internal limbs) and is never zeroed on drop. Recommendation: remove `Copy`, redact `Debug`, zero on drop. This is a breaking change.

Fix: `SecretKey` is no longer `Copy` (`Clone` stays, so copies are explicit), `Debug` prints `SecretKey(<redacted>)`, and `Drop` overwrites the key with a volatile write, without adding a dependency. `tests/secret_key.rs` covers the redaction and the zeroing. Remaining limits, stated in the type's documentation: a move may leave a stale copy of the bytes in memory, and the `Vec` returned by `serialize` is not erased.

### 9. Public point fields (Low)

`G1` and `G2` expose `pub x, y, z` in the C library's internal (Montgomery) representation. Callers can build points that never went through validation, and the internal layout becomes part of the public API.

Fix: the fields are private. A second route to unvalidated points turned up while fixing this: a failed `G1::deserialize`, `G2::deserialize` or `G2::deserialize_g2` returned `false` but left an invalid point in `self`. They now leave `self` unchanged, like `G2::set_str`; `SecretKey::deserialize` and `SecretKey::set_hex_str` could likewise overwrite the existing key on failure and have the same fix. `tests/deserialize.rs` covers all five. Points outside the prime-order subgroup can still be deserialized after disabling the order check, which takes an `unsafe` call (finding 3).

### 10. `aggregate(&[])` (Low)

`G1::aggregate` returns early on an empty slice and leaves the previous value in place. Go's `Sign.Aggregate` passes `n = 0` to C, which sets the result to the identity.

Fix: `G1::aggregate` sets `self` to the identity when the slice is empty. `G1::aggregate_checked` already rejected an empty slice. `tests/checked.rs` covers both.

### 11. KOSK only (Info)

Only the KOSK aggregation scheme (active on mainnet) can be implemented with this crate. The older no-KOSK scheme (`signing/mcl/multisig/bls.go`) needs scalar multiplication of points, which isn't exposed, so early-epoch aggregate signatures can't be verified.

Resolution: accepted as a known limitation and documented in the README ("Known limitations"). No code change.

### 12. API cleanup (Info)

- `GT` is exported but nothing can produce one (no pairing function).
- `G2::deserialize` and `G2::deserialize_g2` behave identically (confirmed by the differential test).
- `G1::verify` takes the 288-byte `G2` by value.

Fix: `GT` is removed. `G2::deserialize_g2` is deprecated and forwards to `G2::deserialize`; it is kept for now because `mx-sdk-rs` calls it. `G1::verify` takes `&G2`, like `verify_checked`.

### 13. Concurrent first key generation (Medium)

Found on 2026-12-30, while reviewing the fixes above. The C library creates its random generator (`mcl::fp::RandGen`, which opens `/dev/urandom`) on first use, in function-local statics compiled without thread-safe initialisation: none of the archives references `__cxa_guard_acquire`. When two threads make the first `SecretKey::set_by_csprng` call at the same time, both construct it and both register its destructor, so the file is closed twice at exit and glibc aborts with `free(): double free detected`. The generated keys are not affected.

This is reachable from safe code. It is the likely reason for the `BLS_MUTEX` in `mx-sdk-rs`, added in a commit named "fix double free issue" (`a16451e79e`).

Processes aborted out of 200, each with 8 threads generating a key as their first call (Debian 13 containers; x86_64 emulated on an arm64 host):

| | Linux x86_64 | Linux arm64 |
|---|---|---|
| 0.2.1 (archives v1.28.2) | 3 | 0 |
| archives v1.37.0, before the fix | 15 | 150 |
| after the fix | 0 | 0 |

Fix: `set_by_csprng` holds a lock around the C call, the only one in this crate that uses the random generator. The generator's statics are the only ones of this kind in the archives, apart from a cached macOS version number in the x86_64 macOS one. `tests/threads.rs` repeats the race in 50 fresh processes, and also signs, aggregates and verifies from 8 threads at once.

## Tests and CI

- ~~No negative tests: invalid encodings, non-subgroup points, identity points, invalid secret keys.~~ Fixed: covered by the Go vectors below, `tests/checked.rs` and `tests/deserialize.rs`.
- ~~No test vectors produced by the Go implementation.~~ Fixed: `tests/go_vectors.rs` replays 234 cases generated by `tools/go-vectors` with `mx-chain-crypto-go v1.3.3`, with no mismatches. It runs as part of `cargo test`, so in CI too.
- ~~The origin of `tests/*.txt` isn't documented.~~ Fixed: documented in `tests/test.rs`. The files come from herumi/bls-eth-rust and were adapted to the MultiversX variant in commit `804a664`; `mx-chain-crypto-go v1.3.3` gives the same result in all 23 cases.
- ~~Test vector files are opened with paths relative to the current directory.~~ Fixed: they are embedded with `include_str!`.
- ~~CI doesn't cover Linux arm64 or macOS x86_64 (`macos-latest` is arm64).~~ Fixed: added `ubuntu-24.04-arm` and `macos-15-intel`.

## Positives

- Bundled archives are verifiably the upstream release.
- Decoding requires the whole buffer to be consumed, exactly like the Go binding.
- Initialisation is guarded by `std::sync::Once`.
- `cargo test` and `cargo clippy --all-targets -- -D warnings` pass.

## Recommended order of work

1. Initialise before every C call, and panic if `blsInit` fails (both done).
2. Make the order toggles `unsafe` and fix the README default (done).
3. Fix `build.rs` (`CARGO_MANIFEST_DIR`, `links`) (done).
4. Add checked sign/verify matching Go (done).
5. Correct FFI types (done), make `set_str` return `Result` (done), harden `SecretKey` (done).
6. Commit the Go-generated vectors as tests and run them in CI (done); upgrade the archives to v1.37.0 (done).
7. Serialise key generation (done).
