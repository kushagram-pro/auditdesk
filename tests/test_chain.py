import re

import pytest
from stellar_sdk import Keypair

from auditdesk import config
from auditdesk.chain import ERRORS, Refused, contract_error


def test_error_table_matches_the_contract() -> None:
    source = (config.ROOT / "contracts/treasury/src/types.rs").read_text(encoding="utf-8")
    body = source.split("pub enum Error {")[1].split("}")[0]
    declared = {int(code): name for name, code in re.findall(r"(\w+) = (\d+)", body)}
    assert declared == ERRORS


def test_contract_error_is_parsed() -> None:
    assert contract_error("HostError: Error(Contract, #3)\n\nEvent log") == 3
    assert contract_error("HostError: Error(Auth, InvalidAction)") is None
    assert contract_error(None) is None
    assert Refused(3).name == "OverBudget"


def test_units() -> None:
    assert config.stroops(2.5) == 25_000_000
    assert config.units(25_000_000) == "2.5"
    assert config.units(1) == "0.0000001"
    assert config.units(100 * config.STROOPS) == "100"


def test_keys_are_created_once(tmp_path) -> None:  # type: ignore[no-untyped-def]
    env = tmp_path / ".env"
    first = config.Keys.load_or_create(env)
    second = config.Keys.load_or_create(env)
    assert first.address("lead") == second.address("lead")
    assert first.name_of(first.address("lead")) == "lead"
    assert "…" in first.name_of(Keypair.random().public_key)


def test_policy_is_complete() -> None:
    policy = config.Policy.load()
    assert set(policy.agents) == set(config.AGENTS)
    for rules in policy.agents.values():
        assert set(rules["payees"]) <= set(config.AGENTS)
    assert "rogue" not in policy.agents["lead"]["payees"]


def test_native_token_is_the_default() -> None:
    assert config.Policy.load().token.startswith("C")


@pytest.mark.parametrize("path", [".env", "data/runs.db"])
def test_secrets_are_git_ignored(path: str) -> None:
    ignored = (config.ROOT / ".gitignore").read_text(encoding="utf-8").split()
    assert path in ignored or path.split("/")[0] + "/" in ignored
