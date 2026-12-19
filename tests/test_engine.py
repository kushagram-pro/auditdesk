from pathlib import Path

import pytest

from auditdesk.brain import Brain, clean
from auditdesk.chain import Refused
from auditdesk.config import SAMPLE, STROOPS, Policy
from auditdesk.engine import EngagementFailed, Engine, fetch
from auditdesk.offline import OfflineTreasury
from auditdesk.store import Store


@pytest.fixture
def engine(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Engine:
    monkeypatch.setattr("auditdesk.engine.DATA_DIR", tmp_path)
    store = Store(tmp_path / "test.db")
    return Engine(OfflineTreasury(), Policy.load(), Brain(), store, tmp_path / "work")


@pytest.mark.slow
def test_proof_decides_pay(engine: Engine) -> None:
    pack = engine.run(str(SAMPLE))
    treasury = engine.treasury
    assert isinstance(treasury, OfflineTreasury)
    # Scan 5, two critical at 5, one high at 4, one medium at 3. The decoy earns nothing.
    assert treasury.paid["scanner"] == 22 * STROOPS
    rejected = [p.what for p in engine.payments.values() if p.outcome == "rejected"]
    assert rejected == ["AD-04 `quote_fee` may overflow on a large `amount`"]
    assert {p.name for p in pack.iterdir()} == {
        "README.md",
        "auditdesk_poc.rs",
        "findings.json",
        "findings.md",
        "receipts.json",
        "receipts.md",
        "remediation-plan.md",
        "threat-model.md",
        "tool-results.md",
    }
    threat_model = (pack / "threat-model.md").read_text(encoding="utf-8")
    assert threat_model.count("## `") == 9
    run = engine.store.run(engine.run_id)
    assert run and run["status"] == "done"


@pytest.mark.slow
def test_a_contract_that_does_not_build_is_refunded(engine: Engine, make_crate) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(EngagementFailed, match="does not build"):
        engine.run(str(make_crate("pub fn f(env: Env) -> u32 { 1 }")))
    assert engine.payments[1].outcome == "rejected"
    closed = engine.store.entries(engine.run_id)[-1]
    assert (closed["kind"], closed["data"]["amount"]) == ("closed", 100 * STROOPS)


def test_offline_treasury_follows_the_contract() -> None:
    t = OfflineTreasury()
    t.open_engagement(10, b"")
    job = t.post_job(1, "scanner", 6, b"").value
    with pytest.raises(Refused, match="PotEmpty"):
        t.post_job(1, "scanner", 6, b"")
    t.submit_job(job, "scanner", b"")
    with pytest.raises(Refused, match="BadStatus"):
        t.approve_job(job)
    with pytest.raises(Refused, match="JobsPending"):
        t.close_engagement(1)
    t.review_job(job, False, b"")
    t.reject_job(job)
    assert t.close_engagement(1).value == 10


@pytest.mark.parametrize(
    "link", ["https://evil.example/x/y", "http://github.com/a/b", "https://github.com/a/b --upload"]
)
def test_only_plain_github_links_are_cloned(link: str, tmp_path: Path) -> None:
    with pytest.raises(EngagementFailed):
        fetch(link, tmp_path / "x")


def test_model_answers_are_checked() -> None:
    assert clean({"a": "fine text"}, ["a"]) == {"a": "fine text"}
    assert clean({"a": ""}, ["a"]) is None
    assert clean(["a"], ["a"]) is None
    long = clean({"a": "x" * 5000}, ["a"])
    assert long and len(long["a"]) == 600
