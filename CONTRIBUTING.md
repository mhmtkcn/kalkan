# Contributing

Kalkan is a defensive local administration tool. Keep changes narrowly scoped,
reviewable and reversible. Use branches and pull requests rather than
replacing prior releases. Add tests for behavior changes.

Build with a supported Go toolchain and run:

```sh
go fmt ./...
go vet ./...
go test -race ./...
```

Where an IETF RFC defines the behaviour you inspect or change, cite it in a
code comment and add it to [docs/STANDARDS.md](docs/STANDARDS.md).

For any mutating operation, document failure handling, affected platforms,
privilege requirements, recovery steps and tests on an isolated VM.
Never include credentials, private infrastructure information or telemetry.
See the [security policy](SECURITY.md) for confidential reporting.
