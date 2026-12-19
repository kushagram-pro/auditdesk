"""Builds the audit-readiness pack: the files the client takes away."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .analysis.rules import Finding
from .analysis.runner import INCONCLUSIVE, NOT_REPRODUCED, REPRODUCED, ToolReport
from .analysis.source import Crate
from .config import units
from .writers import EXAMPLES, STRIDE, ThreatEntry, summary


@dataclass
class Payment:
    """One job as it ended, with every transaction that belongs to it."""

    job_id: int
    worker: str
    what: str
    amount: int
    outcome: str = "open"
    txs: dict[str, str] = field(default_factory=dict)


@dataclass
class PackInput:
    crate: Crate
    brain: str
    tools: ToolReport
    findings: list[Finding]
    verdicts: dict[str, str]
    notes: dict[str, str]
    stories: dict[str, str]
    threats: list[ThreatEntry]
    poc_code: str
    payments: list[Payment]
    engagement: dict[str, str]
    explorer: str


def build(p: PackInput, folder: Path) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    files = {
        "README.md": _readme(p),
        "findings.md": _findings(p),
        "findings.json": json.dumps(
            [
                f.to_dict() | {"verdict": p.verdicts[f.id], "note": p.notes.get(f.id, "")}
                for f in p.findings
            ],
            indent=2,
        ),
        "threat-model.md": _threat_model(p),
        "remediation-plan.md": _remediation(p),
        "tool-results.md": _tools(p.tools),
        "receipts.md": _receipts(p),
        "receipts.json": json.dumps([asdict(x) for x in p.payments], indent=2),
    }
    if p.poc_code:
        files["auditdesk_poc.rs"] = p.poc_code
    for name, text in files.items():
        (folder / name).write_text(text.rstrip() + "\n", encoding="utf-8")
    return folder


NOTE = "Unverified note from the language model:"
_LIMITS = (
    "This pack prepares a contract for a professional audit and does not replace one. It covers "
    "five classes of mistake that can be tested by machine. Design flaws, economic attacks and "
    "anything outside those classes need a human auditor."
)


def _by_verdict(p: PackInput, verdict: str) -> list[Finding]:
    return [f for f in p.findings if p.verdicts[f.id] == verdict]


def _readme(p: PackInput) -> str:
    proved = _by_verdict(p, REPRODUCED)
    dismissed, unclear = _by_verdict(p, NOT_REPRODUCED), _by_verdict(p, INCONCLUSIVE)
    rows = "\n".join(
        f"| {f.id} | {f.severity} | {_cell(f.title)} | `{f.file}:{f.line}` | {p.verdicts[f.id]} |"
        for f in p.findings
    )
    head = "| Id | Severity | Finding | Where | Test result |\n| --- | --- | --- | --- | --- |"
    table = f"{head}\n{rows}"
    tests = (
        "To run the attacks yourself, copy `auditdesk_poc.rs` into the contract's `src` folder, "
        "add `#[cfg(test)] mod auditdesk_poc;` to `lib.rs`, and run "
        "`cargo test --features soroban-sdk/testutils`. A test passes while its bug exists.\n\n"
        if p.poc_code
        else ""
    )
    return f"""# Audit-readiness pack: {p.crate.name}

{summary(p.crate, proved, len(dismissed), len(unclear))}

{table if p.findings else "The rule checks raised nothing."}

## In this pack

- `findings.md`: each finding with its cause and test result
- `remediation-plan.md`: what to fix, in order
- `threat-model.md`: STRIDE notes for every public function
- `tool-results.md`: build, clippy and your own tests
- `auditdesk_poc.rs`: one attack per finding, ready to run
- `receipts.md`: what each agent was paid, with transaction links

{tests}## What this is not

{_LIMITS}

Notes by: {p.brain}. They are labelled where they appear, and no finding, fix, test result
or payment depends on them.
"""


def _findings(p: PackInput) -> str:
    out = ["# Findings\n"]
    groups = (
        ("Proved by a working attack", REPRODUCED),
        ("Not tested: check by hand", INCONCLUSIVE),
        ("Raised and dismissed: the attack failed", NOT_REPRODUCED),
    )
    for heading, verdict in groups:
        found = _by_verdict(p, verdict)
        if not found:
            continue
        out.append(f"## {heading}\n")
        for f in found:
            out.append(f"### {f.id}: {f.title}\n")
            out.append(f"{f.severity.capitalize()} · `{f.file}:{f.line}` · rule `{f.rule}`\n")
            if verdict != NOT_REPRODUCED:
                out.append(f"{f.why}\n")
            if note := p.notes.get(f.id):
                out.append(f"Why there is no test result: {note}.\n")
    if not p.findings:
        out.append("The five rule checks raised nothing.")
    return "\n".join(out)


def _remediation(p: PackInput) -> str:
    todo = [f for f in p.findings if p.verdicts[f.id] != NOT_REPRODUCED]
    out = ["# Remediation plan\n"]
    if not todo:
        out.append("Nothing to fix from the rule checks.")
    for number, f in enumerate(todo, 1):
        state = "confirmed" if p.verdicts[f.id] == REPRODUCED else "check by hand first"
        out += [
            f"## {number}. {f.title}\n",
            f"{f.id} · {f.severity} · {state} · `{f.file}:{f.line}`\n",
            *([f"{NOTE} {p.stories[f.id]}\n"] if p.stories.get(f.id) else []),
            f"{f.fix}\n",
            f"```rust\n{EXAMPLES[f.rule]}\n```\n",
            f"Done when: `{f.id}`'s test in `auditdesk_poc.rs` fails, because the attack no "
            "longer works.\n"
            if p.verdicts[f.id] == REPRODUCED
            else "Done when: a person has checked it and written a test for it.\n",
        ]
    return "\n".join(out)


def _threat_model(p: PackInput) -> str:
    out = ["# STRIDE threat model\n", f"Every public function of `{p.crate.name}`.\n"]
    for entry in p.threats:
        linked = f" · findings: {', '.join(entry.findings)}" if entry.findings else ""
        out.append(f"## `{entry.signature}`\n")
        out.append(f"`{entry.where}` · {', '.join(entry.facts)}{linked}\n")
        out.append("| Threat | Assessment |\n| --- | --- |")
        out += [f"| {STRIDE[k]} | {_cell(v)} |" for k, v in entry.threats.items()]
        if entry.note:
            out.append(f"\n{NOTE} {entry.note}")
        out.append("")
    return "\n".join(out)


def _tools(t: ToolReport) -> str:
    out = ["# Tool results\n", f"- Build: {'passes' if t.builds else 'fails'}"]
    out.append(f"- Your tests: {t.tests_passed} passed, {t.tests_failed} failed")
    out.append(f"- Clippy: {len(t.clippy) or 'no'} warning{'' if len(t.clippy) == 1 else 's'}\n")
    out += [f"- `{w['where']}` {_cell(w['text'])} ({w['code']})" for w in t.clippy]
    out.append(f"\n```text\n{t.build_log.replace('```', '')}\n```")
    return "\n".join(out)


def _receipts(p: PackInput) -> str:
    def link(label: str, tx: str) -> str:
        return f"[{label}]({p.explorer}/tx/{tx})" if tx else label

    out = ["# Receipts\n"]
    for key, value in p.engagement.items():
        out.append(f"- {key}: {value}")
    out.append("\n| Job | Agent | Work | Amount | Outcome | Transactions |")
    out.append("| --- | --- | --- | --- | --- | --- |")
    for x in p.payments:
        links = " ".join(link(label, tx) for label, tx in x.txs.items())
        cells = [str(x.job_id), x.worker, _cell(x.what), units(x.amount), x.outcome, links]
        out.append(f"| {' | '.join(cells)} |")
    return "\n".join(out)


def _cell(text: str) -> str:
    """Text that is safe inside a Markdown table, whoever wrote it."""
    return text.replace("|", "\\|").replace("\n", " ").replace("<", "&lt;")
