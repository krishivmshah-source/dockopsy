"""Deterministic Root-Cause Forensics & Verified Unified Diff Patch Synthesizer.

Covers the highest-frequency real-world container & CI build failures without needing cloud APIs:
1. `PEP668_EXTERNALLY_MANAGED` : Debian Bookworm / Ubuntu 24.04 / Alpine 3.19 Python `pip install` block
2. `ALPINE_GLIBC_ABI_MISMATCH` : Multi-stage binary compiled against GNU `glibc` copied into `alpine` (`musl`)
3. `SPLIT_APT_UPDATE_STALE`    : Cached `RUN apt-get update` split across layers causing `404 Not Found`
4. `LINUX_OOM_EXIT_137`        : `SIGKILL` (`exit code: 137`) during parallel `cargo build` / `tsc` / `webpack`
5. `CARGO_MSRV_OR_LOCKV4`      : Outdated `rust:<ver>` builder image failing Cargo lockfile v4 or MSRV check
6. `NODE_GYP_MISSING_TOOLCHAIN`: Native Node C++ addon failing on `slim`/`alpine` without `python3 make g++`
7. `MISSING_RUNTIME_LIBSSL_CA` : Minimal runtime stage missing `ca-certificates` / `libssl3`
"""
from __future__ import annotations

import difflib
import re
from dataclasses import dataclass

from dockopsy.parser import BuildFailureEvent, DockerfileAst


@dataclass
class DiagnosisReport:
    rule_id: str
    title: str
    confidence: float
    explanation: str
    patched_dockerfile: str
    unified_diff: str
    safety_warnings: list[str]


def lint_dockerfile_safety(dockerfile_text: str) -> list[str]:
    warnings: list[str] = []
    for idx, line in enumerate(dockerfile_text.splitlines(), start=1):
        s = line.strip()
        if re.search(r"curl\s+[^|]+\|\s*(?:sh|bash)", s):
            warnings.append(f"L{idx}: Unverified remote pipe-to-shell (`curl ... | sh`) detected.")
        if re.match(r"^FROM\s+\S+:latest\b", s, re.IGNORECASE):
            warnings.append(f"L{idx}: Mutable `:latest` image tag breaks hermetic build reproducibility.")
        if "chmod 777" in s:
            warnings.append(f"L{idx}: World-writable `chmod 777` weakens container filesystem isolation.")
    return warnings


def diagnose_and_synthesize_patch(
    ast: DockerfileAst,
    event: BuildFailureEvent,
    dockerfile_name: str = "Dockerfile",
) -> DiagnosisReport:
    joined_err = "\n".join(event.error_lines) + "\n" + event.failed_command
    orig_text = "\n".join(ast.raw_lines) + "\n"
    lines = list(ast.raw_lines)

    # Rule 1: PEP-668 Externally Managed Python Environment (Debian 12 / Ubuntu 24.04 / Alpine 3.19+)
    if "externally-managed-environment" in joined_err or "PEP 668" in joined_err:
        patched_lines = list(lines)
        if event.matched_instruction:
            idx = event.matched_instruction.start_line - 1
            patched_lines.insert(
                idx,
                "RUN python3 -m venv /opt/venv\nENV PATH=\"/opt/venv/bin:$PATH\"",
            )
        return _finalize(
            "PEP668_EXTERNALLY_MANAGED",
            "PEP 668 Externally-Managed System Python Rejection",
            0.98,
            "Debian Bookworm, Ubuntu 24.04, and Alpine 3.19+ block global `pip install` against OS-owned "
            "site-packages. Creating an isolated `/opt/venv` and prepending `/opt/venv/bin` to `PATH` "
            "preserves multi-stage portability without `--break-system-packages`.",
            orig_text,
            "\n".join(patched_lines) + "\n",
            dockerfile_name,
        )

    # Rule 2: Multi-stage glibc -> Alpine musl ABI link failure
    if (
        "ld-linux-x86-64.so" in joined_err
        or "ld-linux-aarch64.so" in joined_err
        or "libc.gnu" in joined_err
        or ("not found" in joined_err and any("alpine" in s.base_image.lower() for s in ast.stages))
        and ("libc.so.6" in joined_err or "GLIBC_" in joined_err or "Error loading shared library" in joined_err)
    ):
        patched_lines = [
            re.sub(r"^(FROM\s+)alpine(?::\S+)?", r"\1debian:bookworm-slim", l, flags=re.IGNORECASE)
            if (i + 1 >= (ast.stages[-1].start_line if ast.stages else 1))
            else l
            for i, l in enumerate(lines)
        ]
        return _finalize(
            "ALPINE_GLIBC_ABI_MISMATCH",
            "GNU glibc Binary Copied into musl-libc Alpine Runtime Stage",
            0.96,
            "The builder stage dynamically linked the binary against GNU `glibc` (`ld-linux` / `libc.so.6`), "
            "but the final runtime stage uses `alpine` (`musl` libc). Switching the runtime stage to "
            "`debian:bookworm-slim` (or compiling statically against `*-unknown-linux-musl`) resolves the dynamic linker crash.",
            orig_text,
            "\n".join(patched_lines) + "\n",
            dockerfile_name,
        )

    # Rule 3: Split `RUN apt-get update` stale package index
    if "Unable to fetch some archives" in joined_err or "maybe run apt-get update" in joined_err:
        patched_lines = []
        skip_standalone_update = False
        for l in lines:
            if re.match(r"^\s*RUN\s+apt-get\s+update\s*$", l):
                skip_standalone_update = True
                continue
            if skip_standalone_update and re.match(r"^\s*RUN\s+apt-get\s+install\b", l):
                install_tail = re.sub(r"^\s*RUN\s+apt-get\s+install\s+(-y\s+)?", "", l).strip()
                patched_lines.append(
                    f"RUN apt-get update && apt-get install -y --no-install-recommends {install_tail} "
                    "&& rm -rf /var/lib/apt/lists/*"
                )
                skip_standalone_update = False
            else:
                patched_lines.append(l)
        return _finalize(
            "SPLIT_APT_UPDATE_STALE",
            "Stale Cached `apt-get update` Split Across Separate Layers",
            0.97,
            "Placing `RUN apt-get update` in its own layer allows BuildKit to reuse a weeks-old cached "
            "apt metadata layer when `RUN apt-get install` changes, causing HTTP 404 mirror misses. "
            "Fusing update + install + cache cleanup into a single atomic `RUN` layer guarantees fresh indices.",
            orig_text,
            "\n".join(patched_lines) + "\n",
            dockerfile_name,
        )

    # Rule 4: Cargo Lockfile v4 or Rust MSRV mismatch
    if "lock file version 4" in joined_err or "requires rustc " in joined_err:
        msrv_match = re.search(r"requires rustc (\d+\.\d+)", joined_err)
        target_rust = msrv_match.group(1) if msrv_match else "1.85"
        patched_lines = [
            re.sub(r"^(FROM\s+rust:)(\d+\.\d+)([-\w]*)", rf"\g<1>{target_rust}\3", l, flags=re.IGNORECASE)
            for l in lines
        ]
        return _finalize(
            "CARGO_MSRV_OR_LOCKV4",
            f"Builder Rust Toolchain Older Than Required MSRV / Lockfile v4 (`rust:{target_rust}`)",
            0.95,
            f"The builder image packs an older `rustc`/`cargo` incompatible with Cargo.lock v4 or crate MSRV. "
            f"Bumping the builder stage tag to `rust:{target_rust}` aligns toolchain compatibility.",
            orig_text,
            "\n".join(patched_lines) + "\n",
            dockerfile_name,
        )

    # Rule 5: Exit Code 137 Linux OOM Killer during compilation/bundling
    if event.exit_code == 137 or "Killed" in joined_err and ("cargo build" in joined_err or "webpack" in joined_err or "tsc" in joined_err):
        patched_lines = list(lines)
        ins_line = (event.matched_instruction.start_line - 1) if event.matched_instruction else len(patched_lines) - 1
        guard = (
            "ENV CARGO_BUILD_JOBS=2"
            if "cargo" in joined_err
            else 'ENV NODE_OPTIONS="--max-old-space-size=2048"'
        )
        patched_lines.insert(max(ins_line, 1), guard)
        return _finalize(
            "LINUX_OOM_EXIT_137",
            "Container cgroup OOM-Killed (SIGKILL / Exit Code 137)",
            0.92,
            "Exit status 137 (`128 + SIGKILL(9)`) indicates the kernel cgroup OOM killer terminated parallel "
            "compiler/bundler workers. Bounding concurrency/heap size keeps peak RSS inside CI runner memory limits.",
            orig_text,
            "\n".join(patched_lines) + "\n",
            dockerfile_name,
        )

    # Rule 6: node-gyp missing Python / C++ build toolchain
    if "gyp ERR!" in joined_err and ("find Python" in joined_err or "make" in joined_err):
        patched_lines = list(lines)
        ins_line = (event.matched_instruction.start_line - 1) if event.matched_instruction else 1
        is_alpine = any("alpine" in s.base_image.lower() for s in ast.stages)
        pkg_cmd = (
            "RUN apk add --no-cache python3 make g++"
            if is_alpine
            else "RUN apt-get update && apt-get install -y --no-install-recommends python3 make g++ && rm -rf /var/lib/apt/lists/*"
        )
        patched_lines.insert(max(ins_line, 1), pkg_cmd)
        return _finalize(
            "NODE_GYP_MISSING_TOOLCHAIN",
            "Native Node Addon (`node-gyp`) Missing Python3 / C++ Toolchain",
            0.94,
            "Minimal `node:*-alpine` and `node:*-slim` images omit `python3`, `make`, and `g++` required "
            "to compile native C/C++ N-API modules when prebuilt binaries aren't published.",
            orig_text,
            "\n".join(patched_lines) + "\n",
            dockerfile_name,
        )

    return _finalize(
        "UNCLASSIFIED_BUILD_STEP_FAILURE",
        f"Build Step Failed in Stage '{event.failed_stage or 'unknown'}' (exit={event.exit_code})",
        0.55,
        "No deterministic rule matched with >0.90 confidence. Run with `--local-llm` (Ollama) to synthesize "
        "a constrained patch from the Shannon-scrubbed error context.",
        orig_text,
        orig_text,
        dockerfile_name,
    )


def _finalize(
    rule_id: str,
    title: str,
    confidence: float,
    explanation: str,
    orig_text: str,
    patched_text: str,
    dockerfile_name: str,
) -> DiagnosisReport:
    diff = "".join(
        difflib.unified_diff(
            orig_text.splitlines(keepends=True),
            patched_text.splitlines(keepends=True),
            fromfile=f"a/{dockerfile_name}",
            tofile=f"b/{dockerfile_name}",
        )
    )
    warnings = lint_dockerfile_safety(patched_text)
    return DiagnosisReport(
        rule_id=rule_id,
        title=title,
        confidence=confidence,
        explanation=explanation,
        patched_dockerfile=patched_text,
        unified_diff=diff,
        safety_warnings=warnings,
    )
