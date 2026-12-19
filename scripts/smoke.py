"""Runs one tiny engagement on testnet through every contract path, with no CLI."""

import hashlib

from auditdesk.config import Keys, Policy, stroops, units
from auditdesk.treasury import connect, setup


def h(text: str) -> bytes:
    return hashlib.sha256(text.encode()).digest()


def main() -> None:
    policy, keys = Policy.load(), Keys.load_or_create()
    t = connect(policy, keys) or setup(policy, keys)
    start = t.chain.latest_ledger()
    eng = t.open_engagement(stroops(10), h("scope"))
    print("open", eng)
    good = t.post_job(eng.value, "scanner", stroops(2), h("good"))
    bad = t.post_job(eng.value, "scanner", stroops(3), h("bad"))
    for job, passed in ((good.value, True), (bad.value, False)):
        t.submit_job(job, "scanner", h("result"))
        t.review_job(job, passed, h("evidence"))
        print("settle", t.approve_job(job) if passed else t.reject_job(job))
        print(t.job(job))
    print(t.post_job_expecting_refusal(eng.value, "scanner", stroops(500), h("x"), "rogue"))
    print(t.post_job_expecting_refusal(eng.value, "client", stroops(1), h("x"), "rogue"))
    print(t.post_job_expecting_refusal(eng.value, "scanner", stroops(1), h("x"), "rogue"))
    closed = t.close_engagement(eng.value)
    print("refund", units(closed.value), closed.tx_hash)
    for event in t.chain.events(t.id, start)[0]:
        print(event.name, event.data)


if __name__ == "__main__":
    main()
