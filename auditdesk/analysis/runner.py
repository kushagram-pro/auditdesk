"""Runs cargo on a private copy of the client's project."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from ..config import DATA_DIR
from .poc import MARKER, MODULE, test_name, write_tests
from .rules import Finding
from .source import Crate, load_crate, workspace_root

TIMEOUT = 20 * 60
REPRODUCED, NOT_REPRODUCED, INCONCLUSIVE = "reproduced", "not reproduced", "inconclusive"
_SKIP = shutil.ignore_patterns(
    "target", ".git", "node_modules", "test_snapshots", ".venv", ".env*", ".stellar", ".soroban"
)


class ToolMissing(RuntimeError):
    """Rust is not installed."""


@dataclass
class ToolReport:
    builds: bool
    build_log: str
    clippy: list[dict[str, str]] = field(default_factory=list)
    tests_passed: int = 0
    tests_failed: int = 0


@dataclass
class PocRun:
    verdicts: dict[str, str]
    notes: dict[str, str]
    log: str


def cargo() -> str:
    found = shutil.which("cargo") or shutil.which("cargo", path=str(Path.home() / ".cargo/bin"))
    if not found:
        raise ToolMissing("Rust is not installed. Get it from https://rustup.rs")
    return found


def copy_project(crate: Crate, destination: Path) -> Crate:
    """Copies the crate's whole workspace, so the client's files are never touched."""
    root = workspace_root(crate.root)
    if destination.exists():
        shutil.rmtree(destination)
    shutil.copytree(root, destination, ignore=_SKIP)
    # Without its own [workspace], cargo would look for one in the folders above the copy.
    manifest = destination / "Cargo.toml"
    text = manifest.read_text(encoding="utf-8")
    if "workspace" not in tomllib.loads(text):
        manifest.write_text(f"{text.rstrip()}\n\n[workspace]\n", encoding="utf-8")
    return load_crate(destination / crate.root.relative_to(root))


def _cargo(crate: Crate, *args: str) -> subprocess.CompletedProcess[str]:
    for pause in (1, 3, 6):
        done = _cargo_once(crate, *args)
        # Windows can keep a test binary that just ran locked for a moment.
        if "LNK1104" not in done.stdout + done.stderr:
            break
        time.sleep(pause)
    return done


def _cargo_once(crate: Crate, *args: str) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if not re.search(r"SECRET|TOKEN|API_KEY|PASSW", k)}
    env["PATH"] = str(Path(cargo()).parent) + os.pathsep + env.get("PATH", "")
    env.setdefault("CARGO_TARGET_DIR", str(DATA_DIR / "target"))
    env["CARGO_TERM_COLOR"] = "never"
    # Tests must see the same arithmetic as the contract that gets deployed.
    env["CARGO_PROFILE_DEV_OVERFLOW_CHECKS"] = str(crate.overflow_checks).lower()
    try:
        return subprocess.run(
            [cargo(), *args],
            cwd=crate.root,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(args, 124, "", f"stopped after {TIMEOUT} seconds")


def run_tools(crate: Crate) -> ToolReport:
    """Build, clippy and the project's own tests."""
    linted = _cargo(crate, "clippy", "--message-format=json", "--", "-W", "clippy::all")
    warnings: list[dict[str, str]] = []
    errors: list[dict[str, str]] = []
    for line in linted.stdout.splitlines():
        if not line.startswith("{"):
            continue
        entry = json.loads(line)
        message = entry.get("message") if entry.get("reason") == "compiler-message" else None
        if not message or not message["spans"]:
            continue
        span = message["spans"][0]
        where = f"{Path(span['file_name']).as_posix()}:{span['line_start']}"
        item = {
            "where": where,
            "text": message["message"],
            "code": (message["code"] or {}).get("code", ""),
        }
        (errors if message["level"] == "error" else warnings).append(item)
    if linted.returncode != 0:
        log = "\n".join(f"{e['where']}: {e['text']}" for e in errors) or linted.stderr
        return ToolReport(False, _tail(log), warnings)
    tested = _cargo(crate, "test", "--lib", "--features", "soroban-sdk/testutils")
    counts = re.findall(r"test result: \w+\. (\d+) passed; (\d+) failed", tested.stdout)
    return ToolReport(
        builds=True,
        build_log=_tail(tested.stdout if counts else tested.stderr),
        clippy=warnings,
        tests_passed=sum(int(p) for p, _ in counts),
        tests_failed=sum(int(f) for _, f in counts),
    )


def install_tests(crate: Crate, code: str) -> None:
    """Adds the generated module to the copied crate."""
    (crate.root / "src" / f"{MODULE}.rs").write_text(code, encoding="utf-8")
    lib = crate.root / "src" / "lib.rs"
    text = lib.read_text(encoding="utf-8")
    if f"mod {MODULE};" not in text:
        lib.write_text(f"{text}\n#[cfg(test)]\nmod {MODULE};\n", encoding="utf-8")


def run_tests(crate: Crate, code: str, findings: Iterable[Finding]) -> PocRun:
    """Runs a test module and reads the verdict each test printed."""
    findings = list(findings)
    install_tests(crate, code)
    done = _cargo(
        crate, "test", "--lib", "--features", "soroban-sdk/testutils", f"{MODULE}::",
        "--", "--nocapture", "--test-threads=1",
    )  # fmt: skip
    printed = dict(re.findall(rf"{MARKER} (AD-\d+) (\w+)", done.stdout))
    verdicts, notes = {}, {}
    for finding in findings:
        word = printed.get(finding.id)
        if word:
            verdicts[finding.id] = REPRODUCED if word == "REPRODUCED" else NOT_REPRODUCED
        else:
            verdicts[finding.id] = INCONCLUSIVE
            compiled = "Running unittests" in done.stderr
            notes[finding.id] = (
                "the test crashed before reaching a verdict"
                if compiled
                else "the test did not compile"
            )
    return PocRun(verdicts, notes, _tail(done.stderr + "\n" + done.stdout, 12_000))


def prove(crate: Crate, findings: list[Finding]) -> tuple[str, PocRun]:
    """Writes the tests for `findings` and runs them.

    One test that does not compile would take the others down with it, so in
    that case each is tried alone and the broken ones are dropped.
    """
    code, skipped = write_tests(crate, findings)
    wanted = [f for f in findings if f.id not in skipped]
    run = run_tests(crate, code, wanted) if wanted else PocRun({}, {}, "")
    if len(wanted) > 1 and wanted[0].id in run.notes and "compile" in run.notes[wanted[0].id]:
        working = []
        for finding in wanted:
            alone = run_tests(crate, write_tests(crate, [finding])[0], [finding])
            if "compile" in alone.notes.get(finding.id, ""):
                skipped[finding.id] = "the generated test did not compile"
            else:
                working.append(finding)
        code, _ = write_tests(crate, working)
        run = run_tests(crate, code, working) if working else PocRun({}, {}, run.log)
    for finding_id, reason in skipped.items():
        run.verdicts[finding_id] = INCONCLUSIVE
        run.notes[finding_id] = reason
    return code, run


def has_test(code: str, finding: Finding) -> bool:
    return f"fn {test_name(finding)}()" in code


def _tail(text: str, limit: int = 4_000) -> str:
    return text.strip()[-limit:]
