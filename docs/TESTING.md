# Testing emp3r0r

The Go module root is `core/`. Run all Go test commands from `core/`:

```bash
cd core
go test ./...                                     # full suite
go test ./lib/crypto/...                          # one package tree
go test -v -run TestParseCmd ./lib/util/...       # single test
go test -coverprofile=coverage.out ./...          # coverage (inspect with go tool cover -func/-html)
EMP3R0R_RACE_ON=1 go test -race ./...             # race detector (CI configuration)
```

`EMP3R0R_RACE_ON=1` skips a small set of real-process/full-stack/PE-mapping integration tests that flake under `-race`; leave it unset for normal `go test ./...`.

## Toolchain- and platform-dependent tests

- `lib/coffloader` (`TestZigCompiledBOF`) and `c_agent` (`make -C core/c_agent test`, `test_rvvm`) require `zig` on `PATH` (unit tests and fuzzers use ASan/UBSan; `make coverage` uses GCC/`gcov`).
- `modules/stager_linux/test` requires Linux + `CGO_ENABLED=1`; `make -C core/modules/stager_linux test` runs stager mask and LZSS unit tests.
- `lib/memmod` and `lib/syscall/smw` require Windows cgo, MSYS2 mingw-w64, and `nasm`.
- `lib/driver` load/unload round-trip runs only when `EMP3R0R_TEST_DRIVER_PATH` points to a signed `.sys` file.
- `internal/transport` ECH integration tests query live DoH/ECH endpoints; pass `-short` when offline.
- Tor end-to-end tests are opt-in and require a `tor` binary plus network access:
  ```bash
  EMP3R0R_TOR_INTEGRATION=1 TOR_BIN=/path/to/tor go test -v -timeout 8m -run TestTorCustomC2EndToEnd ./transports/tor
  ```
  Optional: `TOR_LIBDIR` (library path) and `EMP3R0R_TOR_KEEP=1` (keep temp workspace).

## CI (`.github/workflows/test.yml`)

Runs on pushes/PRs touching `core/` on `v5` with Go 1.26 and Zig 0.16.0:

- **Linux (`ubuntu-latest`)**: `make -C core/c_agent test` (including mbedTLS, PE identity, and overlay tests), `EMP3R0R_RACE_ON=1 go test -v -race -covermode=atomic ./...`, then Zig-backed cgo BOF, `internal/cc/modules`, and `stager_linux` integration tests; uploads coverage to Codecov.
- **Windows (`windows-latest`)**: MSYS2 mingw-w64 + `nasm` + Zig 0.16.0, `go test -v -race` on agent/shared packages, native Windows `make -C core/c_agent win-bof-e2e`, and native `TestCAgentWindowsEndToEnd` (real C2 server + Windows C agent end-to-end).
- **Fuzzing (`schedule` / `workflow_dispatch`)**: runs both `core/c_agent` libFuzzer (ASan+UBSan) and all Go `Fuzz*` targets across `core/`. Run any Go fuzz target locally with:
  ```bash
  cd core && go test -run='^$' -fuzz=^FuzzValidateQuery$ -fuzztime=30s ./internal/cc/detection/telemetry
  ```

## Writing tests

- Keep tests in `<file>_test.go` in the same package (external `_test` package only to break import cycles), prefer table-driven `t.Run` subtests, mark helpers with `t.Helper()`, and clean up via `t.Cleanup`/`defer`.
- Gate platform-specific tests with `//go:build` tags.
- Test error paths, malformed/hostile input, boundary cases, and known-answer vectors for crypto/parsers/memfs. Add a failing regression test before fixing a bug.
