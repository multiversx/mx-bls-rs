# Change Log

This file contains a centralizes a trace of all published crate versions, with their changes in short.

## [multiversx-bls 0.3.0] - Unreleased

- Fixes a crash at process exit (`free(): double free detected` on Linux) when several threads generated the first keys of a process at the same time: `SecretKey::set_by_csprng` is now serialised.
- Fixes a segfault when `G1`/`G2` `is_zero` or `is_valid` was the first call in a process: they now initialise the library first.
- `verify_signature_order` and `verify_public_key_order` now initialise the library first, so a setting made before any other call is no longer silently reset.
- Panics if the C library fails to initialise, instead of continuing on an uninitialised curve.
- **Breaking:** `G1::verify_signature_order` and `G2::verify_public_key_order` are now `unsafe fn`. They change a process-wide, unsynchronised setting in the C library; disabling it makes deserialization accept points outside the prime-order subgroup in every thread. Documentation now states the check is enabled by default (it was wrongly described as disabled).
- Fixes the build when the crate is a workspace member in a subdirectory: the static library path is now absolute (from `CARGO_MANIFEST_DIR`).
- **Breaking:** declares `links = "bls384_256"`, so Cargo rejects a dependency graph that would link the herumi C symbols twice, including two semver-incompatible versions of this crate.
- Removes the 32-bit `arm` build targets, which were wrongly linked against the aarch64 archives; they now fail with "Unsupported target".
- The build script reruns only when `build.rs` or `executors/` changes.
- Adds checked functions with the same input checks as mx-chain-crypto-go: `G1::is_valid_point`, `G2::is_valid_point`, `SecretKey::sign_checked`, `G1::verify_checked`, `G1::aggregate_checked` and `G1::fast_aggregate_verify_checked`. The raw functions are unchanged.
- **Breaking:** `G2::set_str` now returns `Result<(), BlsError>`. Invalid input returns `BlsError::InvalidData` and leaves the value unchanged; before, the error was ignored and the point was left partly overwritten and invalid.
- The C function declarations now match the C headers exactly (`c_int` for C `int`, `c_char` for `char *`); several returned or took `int` but were declared as `usize` or `u8`.
- `SecretKey::set_by_csprng` panics with a clear message if the system random source fails, instead of ignoring the error.
- **Breaking:** `SecretKey` is no longer `Copy`; use `clone` where a second copy is really needed. The key is overwritten with zeros on drop, and `Debug` prints `SecretKey(<redacted>)` instead of the key's contents.
- **Breaking:** the `x`, `y` and `z` fields of `G1` and `G2` are now private. They held the C library's internal representation and allowed building points that were never validated; use `serialize` and `from_serialized` instead.
- `G1::deserialize`, `G2::deserialize`, `G2::deserialize_g2`, `SecretKey::deserialize` and `SecretKey::set_hex_str` leave the value unchanged when they return `false`; before, it could be left overwritten, for points with an invalid one.
- `G1::aggregate` with no signatures now sets the value to the identity, as Go does; before, it silently kept the previous value.
- **Breaking:** `G1::verify` takes the public key by reference (`&G2`), like `verify_checked`.
- **Breaking:** removes the `GT` type, which nothing in the crate could produce or use.
- Deprecates `G2::deserialize_g2`, which is identical to `G2::deserialize`.
- Documents that only the KOSK multi-signature scheme is supported.
- Adds test vectors generated with mx-chain-crypto-go v1.3.3 (`tests/go_vectors.txt`), and their generator (`tools/go-vectors`).
- Upgrades the bundled static libraries from bls-go-binary v1.28.2 to v1.37.0, the version used by the MultiversX node. On x86_64 Linux and Windows, linking now needs the `libstdc++` of GCC 11 or newer.
- CI also runs on Linux arm64 and macOS x86_64.


## [multiversx-bls 0.2.1] - 2026-05-27

- Fixes Windows build: correctly links the Windows AMD64 static library and conditionally links `stdc++` only for the GNU toolchain.
- Upgraded to edition 2024.


## [multiversx-bls 0.2.0] - 2025-09-16

- Adds new functionality to the `SecretKey` type: `is_zero` and `is_valid`. This allows users to check if a secret key is valid or zero


## [multiversx-bls 0.1.0] - 2025-09-04

- First version, forked from `herumi/bls-eth-rust`, but completely reworked.
