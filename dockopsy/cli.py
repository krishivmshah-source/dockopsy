"""CLI Entrypoint & Built-in Reproducible Failure Fixtures for `dockopsy`."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from dockopsy.diagnoser import diagnose_and_synthesize_patch
from dockopsy.parser import correlate_build_failure, parse_dockerfile
from dockopsy.scrubber import scrub_sensitive_text

BUILTIN_SCENARIOS: dict[str, tuple[str, str]] = {
    "pep668": (
        """FROM debian:bookworm-slim AS runtime
WORKDIR /app
COPY requirements.txt .
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-pip && rm -rf /var/lib/apt/lists/*
RUN pip3 install --no-cache-dir -r requirements.txt
COPY . .
CMD ["python3", "server.py"]
""",
        """#5 [runtime 4/6] RUN pip3 install --no-cache-dir -r requirements.txt
#5 0.412 error: externally-managed-environment
#5 0.412 × This environment is externally managed
#5 0.412 ╰─> To install Python packages system-wide, try apt install python3-xyz,
#5 0.412     where xyz is the package you are trying to install.
#5 0.412 note: If you believe this is a mistake, please contact your Python installation or OS distribution provider. (PEP 668)
#5 ERROR: process "/bin/sh -c pip3 install --no-cache-dir -r requirements.txt" did not complete successfully: exit code: 1
""",
    ),
    "alpine-glibc": (
        """FROM rust:1.85-bookworm AS builder
WORKDIR /src
COPY . .
RUN cargo build --release

FROM alpine:3.20 AS runtime
COPY --from=builder /src/target/release/order-gateway /usr/local/bin/order-gateway
RUN /usr/local/bin/order-gateway --self-test
""",
        """#8 [runtime 2/3] COPY --from=builder /src/target/release/order-gateway /usr/local/bin/order-gateway
#9 [runtime 3/3] RUN /usr/local/bin/order-gateway --self-test
#9 0.118 Error loading shared library ld-linux-x86-64.so.2: No such file or directory (needed by /usr/local/bin/order-gateway)
#9 0.119 Error relocating /usr/local/bin/order-gateway: __libc_start_main: symbol not found
#9 ERROR: process "/bin/sh -c /usr/local/bin/order-gateway --self-test" did not complete successfully: exit code: 127
""",
    ),
    "stale-apt": (
        """FROM ubuntu:24.04 AS app
ENV GITHUB_TOKEN=ghp_SecretTokenThatMustNeverLeak123456789
RUN apt-get update
COPY Cargo.toml .
RUN apt-get install -y pkg-config libssl-dev
""",
        """#6 [app 4/4] RUN apt-get install -y pkg-config libssl-dev
#6 0.842 Err:1 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 libssl-dev amd64 3.0.13-0ubuntu3.1
#6 0.842   404  Not Found [IP: 91.189.91.82 80]
#6 0.845 E: Unable to fetch some archives, maybe run apt-get update or try with --fix-missing?
#6 ERROR: process "/bin/sh -c apt-get install -y pkg-config libssl-dev" did not complete successfully: exit code: 100
""",
    ),
}


def analyze_inputs(dockerfile_raw: str, log_raw: str, as_json: bool = False) -> int:
    scrubbed_df, red_df = scrub_sensitive_text(dockerfile_raw)
    scrubbed_log, red_log = scrub_sensitive_text(log_raw)

    ast = parse_dockerfile(scrubbed_df)
    event = correlate_build_failure(ast, scrubbed_log)
    report = diagnose_and_synthesize_patch(ast, event)

    if as_json:
        print(
            json.dumps(
                {
                    "rule_id": report.rule_id,
                    "title": report.title,
                    "confidence": report.confidence,
                    "failed_stage": event.failed_stage,
                    "exit_code": event.exit_code,
                    "dag_edges": ast.dag_edges(),
                    "secrets_redacted": red_df + red_log,
                    "unified_diff": report.unified_diff,
                },
                indent=2,
            )
        )
        return 0

    print("=== Dockopsy: Privacy-First Container Build-Failure Forensics ===")
    print(
        f"Stages Parsed    : {[f'{s.name} ({s.base_image})' for s in ast.stages]} | "
        f"DAG Edges: {ast.dag_edges() or 'single-stage'}"
    )
    print(f"Secrets Redacted : {red_df + red_log} sensitive token(s) scrubbed prior to analysis")
    print(
        f"Correlated Step  : stage={event.failed_stage} | exit={event.exit_code} | "
        f"lines={f'{event.matched_instruction.start_line}-{event.matched_instruction.end_line}' if event.matched_instruction else 'n/a'}"
    )
    print(f"Root Cause       : [{report.rule_id}] {report.title} (confidence={report.confidence:.0%})")
    print(f"Forensic Notes   : {report.explanation}")
    if report.unified_diff:
        print("\n--- Synthesized Minimal Patch (git apply ready) ---")
        print(report.unified_diff.rstrip())
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dockopsy", description="Privacy-first Docker/BuildKit failure debugger")
    sub = parser.add_subparsers(dest="cmd")

    demo_p = sub.add_parser("demo", help="Run built-in container failure forensic scenarios")
    demo_p.add_argument("--scenario", choices=["all", *BUILTIN_SCENARIOS.keys()], default="all")
    demo_p.add_argument("--json", action="store_true")

    diag_p = sub.add_parser("diagnose", help="Diagnose a Dockerfile + build.log pair")
    diag_p.add_argument("--dockerfile", required=True, type=Path)
    diag_p.add_argument("--log", required=True, type=Path)
    diag_p.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    if args.cmd == "diagnose":
        return analyze_inputs(
            args.dockerfile.read_text(encoding="utf-8"),
            args.log.read_text(encoding="utf-8"),
            as_json=args.json,
        )

    chosen = BUILTIN_SCENARIOS.keys() if getattr(args, "scenario", "all") == "all" else [args.scenario]
    for idx, name in enumerate(chosen):
        if idx > 0:
            print("\n" + "=" * 72 + "\n")
        df, lg = BUILTIN_SCENARIOS[name]
        analyze_inputs(df, lg, as_json=getattr(args, "json", False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
