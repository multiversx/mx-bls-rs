# go-vectors

Generates `tests/go_vectors.txt`, the test vectors that `tests/go_vectors.rs` replays. It runs the BLS code of the MultiversX node, `mx-chain-crypto-go`, at the versions pinned in `go.mod`, on fixed inputs, so the output is reproducible.

Only needed to change the vectors; `cargo test` uses the committed file and does not need Go.

```sh
cd tools/go-vectors
go run . ../../tests/go_vectors.txt
```

After adding or removing cases, update `EXPECTED_COUNTS` in `tests/go_vectors.rs`. After changing a version in `go.mod`, update the header in `main.go`.

`testkeys.txt` holds BLS key pairs that `mx-chain-go` publishes for testing.
