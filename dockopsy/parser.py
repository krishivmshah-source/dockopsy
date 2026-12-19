"""Dockerfile AST & Multi-Stage Dependency DAG Parser + BuildKit Failure Log Correlator."""
from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass
class DockerInstruction:
    opcode: str
    args: str
    start_line: int  # 1-indexed inclusive
    end_line: int    # 1-indexed inclusive
    raw_text: str
    stage_name: str


@dataclass
class DockerStage:
    index: int
    name: str
    base_image: str
    start_line: int
    instructions: list[DockerInstruction] = field(default_factory=list)
    depends_on_stages: set[str] = field(default_factory=set)


@dataclass
class DockerfileAst:
    raw_lines: list[str]
    stages: list[DockerStage]

    def stage_by_name(self, name: str) -> DockerStage | None:
        for s in self.stages:
            if s.name == name:
                return s
        return None

    def dag_edges(self) -> list[tuple[str, str]]:
        edges: list[tuple[str, str]] = []
        for s in self.stages:
            for dep in sorted(s.depends_on_stages):
                edges.append((dep, s.name))
        return edges


@dataclass
class BuildFailureEvent:
    failed_stage: str | None
    failed_command: str
    exit_code: int | None
    error_lines: list[str]
    matched_instruction: DockerInstruction | None


FROM_RE = re.compile(r"^FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", re.IGNORECASE)
COPY_FROM_RE = re.compile(r"--from=(\S+)", re.IGNORECASE)
BUILDKIT_STEP_RE = re.compile(r"^#(\d+)\s+\[([^\s\]]+)\s+[^\]]+\]\s+(RUN|COPY|ADD)\s+(.+)$")
BUILDKIT_OUT_RE = re.compile(r"^#(\d+)\s+(?:\d+\.\d+\s+)?(.*)$")
BUILDKIT_ERR_RE = re.compile(
    r'ERROR:\s+process\s+"([^"]+)"\s+did not complete successfully:\s+exit code:\s+(\d+)'
)
CLASSIC_ERR_RE = re.compile(r"The command '([^']+)' returned a non-zero code:\s*(\d+)")


def parse_dockerfile(content: str) -> DockerfileAst:
    raw_lines = content.splitlines()
    logical_blocks: list[tuple[int, int, str]] = []

    i = 0
    while i < len(raw_lines):
        stripped = raw_lines[i].strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        start = i + 1
        acc = [stripped.rstrip("\\").strip() if stripped.endswith("\\") else stripped]
        while raw_lines[i].rstrip().endswith("\\") and i + 1 < len(raw_lines):
            i += 1
            nxt = raw_lines[i].strip()
            if nxt.startswith("#"):
                continue
            acc.append(nxt.rstrip("\\").strip() if nxt.endswith("\\") else nxt)
        end = i + 1
        logical_blocks.append((start, end, " ".join(acc)))
        i += 1

    stages: list[DockerStage] = []
    known_names: set[str] = set()

    for start, end, logical in logical_blocks:
        parts = logical.split(None, 1)
        opcode = parts[0].upper()
        args = parts[1] if len(parts) > 1 else ""
        raw_slice = "\n".join(raw_lines[start - 1 : end])

        if opcode == "FROM":
            m = FROM_RE.match(logical)
            base_img = m.group(1) if m else args.split()[0]
            alias = m.group(2) if (m and m.group(2)) else f"stage_{len(stages)}"
            stage = DockerStage(index=len(stages), name=alias, base_image=base_img, start_line=start)
            if base_img in known_names:
                stage.depends_on_stages.add(base_img)
            stages.append(stage)
            known_names.add(alias)
            stage.instructions.append(DockerInstruction(opcode, args, start, end, raw_slice, alias))
        else:
            if not stages:
                stages.append(DockerStage(index=0, name="stage_0", base_image="scratch", start_line=1))
            curr = stages[-1]
            if opcode == "COPY":
                for cm in COPY_FROM_RE.finditer(args):
                    ref = cm.group(1)
                    if ref.isdigit() and int(ref) < len(stages):
                        curr.depends_on_stages.add(stages[int(ref)].name)
                    else:
                        curr.depends_on_stages.add(ref)
            curr.instructions.append(DockerInstruction(opcode, args, start, end, raw_slice, curr.name))

    return DockerfileAst(raw_lines=raw_lines, stages=stages)


def correlate_build_failure(ast: DockerfileAst, build_log: str) -> BuildFailureEvent:
    step_meta: dict[str, tuple[str, str, str]] = {}
    step_logs: dict[str, list[str]] = {}
    failed_cmd = ""
    exit_code: int | None = None
    failed_step_id: str | None = None

    for line in build_log.splitlines():
        sm = BUILDKIT_STEP_RE.match(line.strip())
        if sm:
            sid, stg, op, cmd = sm.groups()
            step_meta[sid] = (stg, op, cmd)
            step_logs.setdefault(sid, [])
            continue

        om = BUILDKIT_OUT_RE.match(line.strip())
        if om:
            sid, payload = om.groups()
            if sid in step_logs:
                if payload.startswith("ERROR: process "):
                    em = BUILDKIT_ERR_RE.search(payload)
                    if em:
                        failed_cmd = em.group(1)
                        exit_code = int(em.group(2))
                        failed_step_id = sid
                else:
                    step_logs[sid].append(payload)
            continue

        em = BUILDKIT_ERR_RE.search(line)
        if em:
            failed_cmd = em.group(1)
            exit_code = int(em.group(2))
            continue

        cm = CLASSIC_ERR_RE.search(line)
        if cm:
            failed_cmd = cm.group(1)
            exit_code = int(cm.group(2))

    if failed_step_id is None and step_logs:
        # Pick the last active step with error output
        failed_step_id = list(step_logs.keys())[-1]

    failed_stage = step_meta[failed_step_id][0] if (failed_step_id and failed_step_id in step_meta) else None
    if not failed_cmd and failed_step_id in step_meta:
        failed_cmd = step_meta[failed_step_id][2]

    err_lines = step_logs.get(failed_step_id or "", [])
    if not err_lines:
        err_lines = [l for l in build_log.splitlines()[-25:] if l.strip()]

    matched_instr = _match_instruction(ast, failed_stage, failed_cmd)
    return BuildFailureEvent(
        failed_stage=failed_stage or (matched_instr.stage_name if matched_instr else None),
        failed_command=failed_cmd,
        exit_code=exit_code,
        error_lines=err_lines,
        matched_instruction=matched_instr,
    )


def _match_instruction(
    ast: DockerfileAst,
    stage_name: str | None,
    failed_cmd: str,
) -> DockerInstruction | None:
    clean_cmd = failed_cmd.replace("/bin/sh -c ", "").strip()
    candidate_stages = [s for s in ast.stages if stage_name is None or s.name == stage_name] or ast.stages

    best: DockerInstruction | None = None
    best_overlap = 0
    cmd_tokens = set(re.findall(r"[A-Za-z0-9_.-]+", clean_cmd))

    for stg in candidate_stages:
        for ins in stg.instructions:
            if ins.opcode not in ("RUN", "COPY", "ADD"):
                continue
            if clean_cmd and clean_cmd in ins.args:
                return ins
            ins_tokens = set(re.findall(r"[A-Za-z0-9_.-]+", ins.args))
            overlap = len(cmd_tokens & ins_tokens)
            if overlap > best_overlap:
                best_overlap = overlap
                best = ins
    return best
