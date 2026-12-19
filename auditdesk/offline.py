"""A stand-in treasury for runs without a network: `auditdesk audit --offline`.

It follows the contract's job rules so the same engine can drive it, but no
money exists and nothing is recorded on-chain.
"""

from __future__ import annotations

import itertools
import threading
from dataclasses import dataclass

from .chain import Receipt, Refused


@dataclass
class _Job:
    worker: str
    amount: int
    status: str = "Open"


class OfflineTreasury:
    id = "offline"

    def __init__(self) -> None:
        self.jobs: dict[int, _Job] = {}
        self.available = 0
        self.paid: dict[str, int] = {}
        self._ids = itertools.count(1)
        self._lock = threading.Lock()

    def open_engagement(self, amount: int, scope_hash: bytes) -> Receipt:
        self.available = amount
        return Receipt("", 1)

    def post_job(self, eng_id: int, worker: str, amount: int, spec_hash: bytes) -> Receipt:
        with self._lock:
            if amount > self.available:
                raise Refused(7)
            self.available -= amount
            job_id = next(self._ids)
            self.jobs[job_id] = _Job(worker, amount)
            return Receipt("", job_id)

    def _move(self, job_id: int, allowed: tuple[str, ...], to: str) -> _Job:
        job = self.jobs[job_id]
        if job.status not in allowed:
            raise Refused(5)
        job.status = to
        return job

    def submit_job(self, job_id: int, worker: str, result_hash: bytes) -> Receipt:
        self._move(job_id, ("Open",), "Submitted")
        return Receipt("", None)

    def review_job(self, job_id: int, passed: bool, evidence_hash: bytes) -> Receipt:
        self._move(job_id, ("Submitted",), "Passed" if passed else "Failed")
        return Receipt("", None)

    def approve_job(self, job_id: int) -> Receipt:
        own_work = self.jobs[job_id].worker == "reviewer"
        job = self._move(job_id, ("Submitted",) if own_work else ("Passed",), "Paid")
        with self._lock:
            self.paid[job.worker] = self.paid.get(job.worker, 0) + job.amount
        return Receipt("", None)

    def reject_job(self, job_id: int) -> Receipt:
        job = self._move(job_id, ("Open", "Submitted", "Failed"), "Refunded")
        with self._lock:
            self.available += job.amount
        return Receipt("", None)

    def close_engagement(self, eng_id: int) -> Receipt:
        if any(j.status not in ("Paid", "Refunded") for j in self.jobs.values()):
            raise Refused(13)
        refund, self.available = self.available, 0
        return Receipt("", refund)
