import pytest

from auditdesk.analysis.rules import RULES, scan
from auditdesk.analysis.source import load_crate
from auditdesk.brain import Brain
from auditdesk.config import SAMPLE
from auditdesk.writers import EXAMPLES, attack_story, threat_model


class Parrot(Brain):
    """A model that always answers the same."""

    def __init__(self, answer: str) -> None:
        self.answer = answer

    def write(self, system: str, prompt: str, fields: list[str]) -> dict[str, str]:
        return dict.fromkeys(fields, self.answer)


def test_threat_model_covers_every_function_and_finding() -> None:
    crate = load_crate(SAMPLE)
    entries = threat_model(crate, scan(crate), Brain(), lambda _: None)
    assert len(entries) == len(crate.entry_points) == 9
    assert all(e.complete for e in entries)
    entries[0].threats["elevation_of_privilege"] = "No path to extra rights."
    assert not entries[0].complete


@pytest.mark.parametrize(
    "answer",
    [
        "No specific threat. There is no risk of spoofing.",
        "This function is safe.",
        "Call env.require_auth() first.",
    ],
)
def test_reassuring_or_invented_notes_are_dropped(answer: str) -> None:
    crate = load_crate(SAMPLE)
    findings = scan(crate)
    entries = threat_model(crate, findings, Parrot(answer), lambda _: None)
    assert {e.note for e in entries} == {""}
    assert attack_story(crate, findings[0], Parrot(answer)) == ""


def test_useful_notes_are_kept_but_never_replace_the_assessment() -> None:
    crate = load_crate(SAMPLE)
    question = "Who can call this after launch?"
    with_model = threat_model(crate, scan(crate), Parrot(question), lambda _: None)
    without = threat_model(crate, scan(crate), Brain(), lambda _: None)
    assert {e.note for e in with_model} == {question}
    assert [e.threats for e in with_model] == [e.threats for e in without]


def test_every_rule_has_fix_code() -> None:
    assert set(EXAMPLES) == {r.id for r in RULES}
