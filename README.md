# dockopsy

`dockopsy` is a small Python CLI for diagnosing broken `docker build` / BuildKit runs and outputting a minimal unified diff patch against the `Dockerfile`.

## What it does

- **Stage graph parsing (`dockopsy/parser.py`)**: Parses `FROM ... AS ...` stages, line continuations, and `COPY --from=...` edges, then maps BuildKit step headers (`#9 [runtime 3/3] RUN ...`) back to the corresponding `Dockerfile` line range.
- **Credential scrubbing (`dockopsy/scrubber.py`)**: Redacts common token formats (`ghp_`, `github_pat_`, `AKIA`, `sk-`, basic-auth URLs, `TOKEN=`/`SECRET=` assignments) plus high-entropy mixed tokens (Shannon entropy >= 4.25 bits) before printing or exporting diagnostics.
- **Failure rules (`dockopsy/diagnoser.py`)**:
  - `ALPINE_GLIBC_ABI_MISMATCH` - binary linked against `glibc` copied into an `alpine` (`musl`) runtime stage.
  - `PEP668_EXTERNALLY_MANAGED` - global `pip install` blocked on Debian 12 / Ubuntu 24.04 / Alpine 3.19+.
  - `SPLIT_APT_UPDATE_STALE` - cached standalone `RUN apt-get update` layer causing 404 mirror misses on `apt-get install`.
  - `CARGO_MSRV_OR_LOCKV4` - builder `rust:<tag>` older than required crate MSRV or lockfile v4.
  - `LINUX_OOM_EXIT_137` - cgroup `SIGKILL` (`exit code: 137`) during parallel `cargo` or bundler runs.
  - `NODE_GYP_MISSING_TOOLCHAIN` - native Node addon build missing `python3`, `make`, and `g++`.

## Usage

```bash
# Run unit tests
PYTHONPATH=. python3 -m unittest discover -s tests -v

# Run built-in failure fixtures (pep668 | alpine-glibc | stale-apt | all)
PYTHONPATH=. python3 -m dockopsy.cli demo --scenario all

# Diagnose a real Dockerfile + BuildKit log
PYTHONPATH=. python3 -m dockopsy.cli diagnose --dockerfile ./Dockerfile --log ./build.log
PYTHONPATH=. python3 -m dockopsy.cli diagnose --dockerfile ./Dockerfile --log ./build.log --json
```

## License

MIT
