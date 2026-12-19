"""Runs one engagement from the client's deposit to the refund.

Lead      hires for each piece of work, settles every job, writes the plan
Scanner   runs the tools and rule checks; earns a bounty per proved finding
Tester    writes one proof-of-concept test per finding
Modeler   writes the STRIDE threat model
Reviewer  repeats the work on a fresh copy and attests the result on-chain

The treasury refuses to pay for work the Reviewer has not passed.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path
from typing import Any, Protocol

from .analysis.rules import Finding, scan
from .analysis.runner import (
    INCONCLUSIVE,
    REPRODUCED,
    PocRun,
    ToolReport,
    copy_project,
    has_test,
    prove,
    run_tests,
    run_tools,
)
from .analysis.source import Crate, load_crate
from .brain import Brain
from .chain import Receipt, Refused
from .config import DATA_DIR, Policy, stroops, units
from .pack import PackInput, Payment, build
from .store import Store
from .writers import STRIDE, ThreatEntry, remediation, threat_model

GITHUB = re.compile(r"https://github\.com/[\w.-]+/[\w.-]+?(\.git)?/?")


class TreasuryLike(Protocol):
    id: str

    def open_engagement(self, amount: int, scope_hash: bytes) -> Receipt: ...
    def post_job(self, eng_id: int, worker: str, amount: int, spec_hash: bytes) -> Receipt: ...
    def submit_job(self, job_id: int, worker: str, result_hash: bytes) -> Receipt: ...
    def review_job(self, job_id: int, passed: bool, evidence_hash: bytes) -> Receipt: ...
    def approve_job(self, job_id: int) -> Receipt: ...
    def reject_job(self, job_id: int) -> Receipt: ...
    def close_engagement(self, eng_id: int) -> Receipt: ...


class EngagementFailed(RuntimeError):
    """The run stopped early; the message says why."""


def fetch(target: str, folder: Path) -> Path:
    """A local folder for `target`, cloning it first when it is a GitHub link."""
    if not target.startswith(("http://", "https://", "git@")):
        return Path(target).expanduser()
    if not GITHUB.fullmatch(target):
        raise EngagementFailed("only https://github.com/owner/repo links can be cloned")
    if folder.exists():
        shutil.rmtree(folder)
    done = subprocess.run(
        ["git", "clone", "--quiet", "--depth", "1", "--", target, str(folder)],
        capture_output=True,
        text=True,
        timeout=300,
    )
    if done.returncode != 0:
        raise EngagementFailed(f"could not clone {target}: {done.stderr.strip()[-300:]}")
    return folder


class Engine:
    def __init__(
        self, treasury: TreasuryLike, policy: Policy, brain: Brain, store: Store, work: Path
    ) -> None:
        self.treasury = treasury
        self.policy = policy
        self.brain = brain
        self.store = store
        self.work = work
        self.run_id = 0
        self.eng_id = 0
        self.payments: dict[int, Payment] = {}
        self.listeners: list[Callable[[str, str, str | None], None]] = []

    # ---- Log and documents ----------------------------------------------

    def say(self, agent: str, kind: str, text: str, tx: str | None = None, **data: Any) -> None:
        self.store.log(self.run_id, agent, kind, text, tx or None, data)
        for listener in self.listeners:
            listener(agent, text, tx or None)

    def _hash(self, kind: str, content: Any) -> bytes:
        """Saves the text locally and returns the hash that goes on-chain."""
        body = content if isinstance(content, str) else json.dumps(content, sort_keys=True)
        digest = hashlib.sha256(body.encode())
        self.store.save_document(self.run_id, kind, digest.hexdigest(), body)
        return digest.digest()

    # ---- Jobs -----------------------------------------------------------

    def _hire(self, worker: str, what: str, price: float, spec: Any) -> Payment:
        amount = stroops(price)
        receipt = self.treasury.post_job(self.eng_id, worker, amount, self._hash("spec", spec))
        job = Payment(receipt.value, worker, what, amount, txs={"posted": receipt.tx_hash})
        self.payments[job.job_id] = job
        self._step(job, "lead", "posted", f"hired {worker} for {units(amount)}: {what}", receipt)
        return job

    def _submit(self, job: Payment, result: Any) -> None:
        receipt = self.treasury.submit_job(job.job_id, job.worker, self._hash("result", result))
        self._step(job, job.worker, "submitted", f"delivered: {job.what}", receipt)

    def _review(self, job: Payment, passed: bool, why: str, evidence: Any) -> None:
        receipt = self.treasury.review_job(job.job_id, passed, self._hash("evidence", evidence))
        kind = "passed" if passed else "failed"
        self._step(job, "reviewer", kind, f"{kind} {job.what}: {why}", receipt)

    def _pay(self, job: Payment) -> None:
        receipt = self.treasury.approve_job(job.job_id)
        self._step(
            job, "lead", "paid", f"paid {job.worker} {units(job.amount)}: {job.what}", receipt
        )

    def _reject(self, job: Payment) -> None:
        receipt = self.treasury.reject_job(job.job_id)
        text = f"rejected {job.what}: {units(job.amount)} back in the pot"
        self._step(job, "lead", "rejected", text, receipt)

    def _step(self, job: Payment, agent: str, kind: str, text: str, receipt: Receipt) -> None:
        job.outcome = kind
        job.txs[kind] = receipt.tx_hash
        self.say(
            agent, kind, text, receipt.tx_hash,
            job_id=job.job_id, worker=job.worker, amount=job.amount, what=job.what,
        )  # fmt: skip

    def _settle(self, job: Payment, passed: bool, why: str, evidence: Any) -> None:
        self._review(job, passed, why, evidence)
        if passed:
            self._pay(job)
        else:
            self._reject(job)

    # ---- The engagement -------------------------------------------------

    def run(self, target: str, before_close: Callable[[Engine], None] | None = None) -> Path:
        """Audits `target` and returns the folder with the readiness pack."""
        self.run_id = self.store.start_run(target, self.brain.name, self.treasury.id)
        try:
            pack = self._engagement(target, before_close)
        except BaseException as exc:
            self.say("lead", "error", f"stopped: {exc}")
            self._unwind()
            self.store.finish_run(self.run_id, "failed")
            raise
        self.store.finish_run(self.run_id, "done", str(pack))
        return pack

    def _engagement(self, target: str, before_close: Callable[[Engine], None] | None) -> Path:
        folder = self.work / f"run-{self.run_id}"
        crate = load_crate(fetch(target, folder / "source"))
        scope = {
            "crate": crate.name,
            "files": {n: hashlib.sha256(t.encode()).hexdigest() for n, t in crate.files.items()},
        }
        deposit = stroops(self.policy.engagement["deposit"])
        opened = self.treasury.open_engagement(deposit, self._hash("scope", scope))
        self.eng_id = opened.value
        self.store.set_engagement(self.run_id, self.eng_id)
        self.say(
            "client", "opened", f"put {units(deposit)} in escrow to check {crate.name}",
            opened.tx_hash, amount=deposit, eng_id=self.eng_id,
        )  # fmt: skip

        with ThreadPoolExecutor(max_workers=6) as pool:
            tools, findings = self._scan(crate, folder)
            modelling = pool.submit(self._threats, crate, findings)
            code, reviewed = self._prove(crate, findings, folder, pool)
            threats = modelling.result()
        self._pay_reviewer(crate, findings, reviewed)

        advice = {}
        for f in findings:
            if reviewed.verdicts[f.id] == REPRODUCED:
                self.say("lead", "working", f"writing the fix for {f.id}")
                advice[f.id] = remediation(crate, f, self.brain)
        if before_close:
            before_close(self)
        closed = self.treasury.close_engagement(self.eng_id)
        self.say(
            "lead", "closed", f"returned {units(closed.value)} unspent to the client",
            closed.tx_hash, amount=closed.value,
        )  # fmt: skip

        pack = build(
            PackInput(
                crate=crate,
                brain=self.brain.name,
                tools=tools,
                findings=findings,
                verdicts=reviewed.verdicts,
                notes=reviewed.notes,
                advice=advice,
                threats=threats,
                poc_code=code,
                payments=sorted(self.payments.values(), key=lambda x: x.job_id),
                engagement=self._summary(deposit, opened, closed),
                explorer=self.policy.network["explorer"],
            ),
            DATA_DIR / "packs" / f"{self.run_id:03}-{crate.name}",
        )
        self.say("lead", "pack", "readiness pack is ready", path=str(pack))
        return pack

    def _summary(self, deposit: int, opened: Receipt, closed: Receipt) -> dict[str, str]:
        if not opened.tx_hash:
            return {"Mode": "offline, no money moved"}
        explorer = self.policy.network["explorer"]
        return {
            "Treasury": f"[{self.treasury.id}]({explorer}/contract/{self.treasury.id})",
            "Engagement": str(self.eng_id),
            "Deposit": f"{units(deposit)} ([transaction]({explorer}/tx/{opened.tx_hash}))",
            "Refund": f"{units(closed.value)} ([transaction]({explorer}/tx/{closed.tx_hash}))",
        }

    def _scan(self, crate: Crate, folder: Path) -> tuple[ToolReport, list[Finding]]:
        job = self._hire(
            "scanner", "tool run and rule checks", self.policy.prices["scan"], crate.name
        )
        self.say("scanner", "working", "running build, clippy, tests and the five rule checks")
        copy = copy_project(crate, folder / "scanner")
        tools = run_tools(copy)
        findings = scan(copy)
        self._submit(job, {"tools": asdict(tools), "findings": [f.to_dict() for f in findings]})

        again = scan(load_crate(crate.root))
        same = again == findings
        self._settle(
            job,
            tools.builds and same,
            f"build passes and a second scan found the same {len(again)} suspicions"
            if tools.builds and same
            else "the contract does not build"
            if same
            else "a second scan disagreed",
            {"findings": [f.to_dict() for f in again], "builds": tools.builds},
        )
        if not tools.builds:
            raise EngagementFailed(f"{crate.name} does not build:\n{tools.build_log[-600:]}")
        return tools, findings

    def _prove(
        self, crate: Crate, findings: list[Finding], folder: Path, pool: ThreadPoolExecutor
    ) -> tuple[str, PocRun]:
        if not findings:
            self.say("scanner", "working", "the rule checks raised nothing")
            return "", PocRun({}, {}, "")

        def claim(f: Finding) -> tuple[Finding, Payment]:
            price = self.policy.prices["finding"][f.severity]
            job = self._hire("scanner", f"{f.id} {f.title}", price, f.rule)
            self._submit(job, f.to_dict())
            return f, job

        funded = findings[: self.policy.engagement["max_bounties"]]
        bounties = [pool.submit(claim, f) for f in funded]
        suite = self._hire(
            "tester",
            "proof-of-concept tests",
            self.policy.prices["poc_suite"],
            [f.id for f in findings],
        )
        self.say("tester", "working", f"writing an attack for each of {len(findings)} suspicions")
        code, own = prove(copy_project(crate, folder / "tester"), findings)
        self._submit(suite, code)

        # The Reviewer trusts nothing the Tester reported: fresh copy, same test file, new run.
        self.say("reviewer", "working", "running every attack again on a fresh copy")
        testable = [f for f in findings if has_test(code, f)]
        reviewed = (
            run_tests(copy_project(crate, folder / "reviewer"), code, testable)
            if testable
            else PocRun({}, {}, "")
        )
        for f in findings:
            if f.id not in reviewed.verdicts:
                reviewed.verdicts[f.id] = INCONCLUSIVE
                reviewed.notes[f.id] = own.notes.get(f.id, "no test was written")
        conclusive = sum(v != INCONCLUSIVE for v in reviewed.verdicts.values())
        for f in findings:
            verdict = reviewed.verdicts[f.id]
            self.say(
                "reviewer", "verdict", f"{f.id} {verdict}: {f.title}", verdict=verdict, id=f.id
            )

        def settle(f: Finding, job: Payment) -> None:
            verdict = reviewed.verdicts[f.id]
            self._settle(job, verdict == REPRODUCED, verdict, {"test": code, "verdict": verdict})

        jobs = [pool.submit(settle, *b.result()) for b in bounties]
        self._settle(
            suite, conclusive > 0, f"{conclusive} of {len(findings)} tests gave a clear answer",
            reviewed.verdicts,
        )  # fmt: skip
        for settled in jobs:
            settled.result()
        return code, reviewed

    def _threats(self, crate: Crate, findings: list[Finding]) -> list[ThreatEntry]:
        job = self._hire(
            "modeler", "STRIDE threat model", self.policy.prices["threat_model"],
            [f.signature for f in crate.entry_points],
        )  # fmt: skip
        entries = threat_model(
            crate, findings, self.brain,
            lambda name: self.say("modeler", "working", f"modelling {name}"),
        )  # fmt: skip
        body = [asdict(e) for e in entries]
        self._submit(job, body)
        covered = {e.signature for e in entries} == {f.signature for f in crate.entry_points}
        filled = all(set(e.threats) == set(STRIDE) and all(e.threats.values()) for e in entries)
        self._settle(
            job, covered and filled,
            f"covers all {len(entries)} public functions and all six categories"
            if covered and filled
            else "functions or categories are missing",
            {"covered": covered, "filled": filled},
        )  # fmt: skip
        return entries

    def _pay_reviewer(self, crate: Crate, findings: list[Finding], reviewed: PocRun) -> None:
        job = self._hire("reviewer", "independent review", self.policy.prices["review"], crate.name)
        self._submit(job, reviewed.verdicts)
        # The treasury lets nobody review their own work, so the Lead checks this one.
        if set(reviewed.verdicts) == {f.id for f in findings}:
            self._pay(job)
        else:
            self._reject(job)

    def _unwind(self) -> None:
        """After a failure: settle what is open, so the client's money is not stuck."""
        if not self.eng_id:
            return
        try:
            for job in self.payments.values():
                if job.outcome == "passed":
                    self._pay(job)
                elif job.outcome not in ("paid", "rejected"):
                    self._reject(job)
            closed = self.treasury.close_engagement(self.eng_id)
            self.say(
                "lead", "closed", f"returned {units(closed.value)} to the client",
                closed.tx_hash, amount=closed.value,
            )  # fmt: skip
        except Refused as refusal:
            self.say(
                "lead", "error",
                f"could not close engagement {self.eng_id} ({refusal.name}). The client can "
                "reclaim the money after seven days.",
            )  # fmt: skip
        except Exception as exc:
            self.say("lead", "error", f"could not close engagement {self.eng_id}: {exc}")
