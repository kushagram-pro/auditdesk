from pathlib import Path

import pytest

from auditdesk.analysis.poc import write_tests
from auditdesk.analysis.rules import scan
from auditdesk.analysis.source import NotAContract, load_crate
from auditdesk.config import ROOT, SAMPLE

WRITE = "env.storage().persistent().set(&K, &1);"


def rules(path: Path) -> list[tuple[str, str]]:
    return [(f.rule, f.function) for f in scan(load_crate(path))]


def test_sample_has_the_five_planted_findings() -> None:
    assert sorted(rules(SAMPLE)) == [
        ("expiring-state", "lock"),
        ("missing-auth", "set_admin"),
        ("overflow", "quote_fee"),
        ("reinitialisation", "init"),
        ("unchecked-sign", "transfer_shares"),
    ]


def test_our_own_treasury_is_clean() -> None:
    assert rules(ROOT / "contracts/treasury") == []


def test_auth_and_writes_are_followed_through_helpers(make_crate) -> None:  # type: ignore[no-untyped-def]
    helpers = f"fn save(env: &Env) {{ {WRITE} }}\nfn only(a: &Address) {{ a.require_auth(); }}"
    bad = "pub fn bad(env: Env) { save(&env); }"
    good = "pub fn good(env: Env, a: Address) { only(&a); save(&env); }"
    assert rules(make_crate(f"{bad}\n{good}", helpers)) == [("missing-auth", "bad")]


def test_comments_do_not_count_as_auth(make_crate) -> None:  # type: ignore[no-untyped-def]
    path = make_crate(f"pub fn f(env: Env) {{ // a.require_auth()\n {WRITE} }}")
    assert rules(path) == [("missing-auth", "f")]


def test_private_functions_and_reads_are_ignored(make_crate) -> None:  # type: ignore[no-untyped-def]
    path = make_crate(f"fn hidden(env: Env) {{ {WRITE} }}\npub fn read(env: Env) -> u32 {{ 1 }}")
    assert rules(path) == []


def test_guarded_init_is_fine(make_crate) -> None:  # type: ignore[no-untyped-def]
    guard = "if env.storage().instance().has(&K) { panic!() }"
    assert rules(make_crate(f"pub fn init(env: Env) {{ {guard} {WRITE} }}")) == []
    assert rules(make_crate(f"pub fn init(env: Env) {{ {WRITE} }}")) == [
        ("reinitialisation", "init")
    ]


@pytest.mark.parametrize("check", ["if x <= 0 { panic!() }", "assert!(x > 0);", "check_amount(x);"])
def test_sign_checks_are_recognised(make_crate, check: str) -> None:  # type: ignore[no-untyped-def]
    body = f"pub fn pay(env: Env, a: Address, x: i128) {{ a.require_auth(); {check} {WRITE} }}"
    assert rules(make_crate(body)) == []


def test_additions_matter_once_overflow_checks_are_off(make_crate) -> None:  # type: ignore[no-untyped-def]
    body = "pub fn quote(env: Env, x: i128) -> i128 { x + 1 }"
    assert rules(make_crate(body, checks=True)) == []
    assert rules(make_crate(body, checks=False)) == [("overflow", "quote")]


def test_unsupported_arguments_are_reported_not_guessed(make_crate) -> None:  # type: ignore[no-untyped-def]
    crate = load_crate(make_crate(f"pub fn f(env: Env, x: Mystery) {{ {WRITE} }}"))
    code, skipped = write_tests(crate, scan(crate))
    assert "Mystery" in skipped["AD-01"]
    assert "#[test]" not in code


def test_folder_without_a_contract_is_refused(tmp_path: Path) -> None:
    with pytest.raises(NotAContract):
        load_crate(tmp_path)


def test_functions_only_the_host_runs_are_skipped(make_crate) -> None:  # type: ignore[no-untyped-def]
    body = f"pub fn __check_auth(env: Env, x: i128) {{ {WRITE} }}"
    assert rules(make_crate(f"{body}\npub fn read(env: Env) -> u32 {{ 1 }}")) == []


@pytest.mark.parametrize(
    ("signature", "severity"),
    [
        ("increment(env: Env)", "low"),
        ("increment(env: Env, by: u32)", "low"),
        ("increment(env: Env, who: Address)", "critical"),
        ("reset(env: Env)", "critical"),
        ("change_fee(env: Env, fee: u32)", "critical"),
        ("set_fee(env: Env, fee: u32)", "critical"),
        ("pause(env: Env)", "critical"),
        ("register(env: Env, who: Address)", "critical"),
    ],
)
def test_open_functions_are_rated_by_what_they_touch(  # type: ignore[no-untyped-def]
    make_crate, signature: str, severity: str
) -> None:
    (finding,) = scan(load_crate(make_crate(f"pub fn {signature} {{ {WRITE} }}")))
    assert (finding.rule, finding.severity) == ("missing-auth", severity)


def test_an_open_function_that_moves_tokens_stays_critical(make_crate) -> None:  # type: ignore[no-untyped-def]
    (finding,) = scan(load_crate(make_crate("pub fn sweep(env: Env) { token.transfer(a, b, c); }")))
    assert finding.severity == "critical"


@pytest.mark.parametrize(
    ("use", "flagged"),
    [
        ("if out < min_out { panic!() }", False),
        ("if min_out >= out { panic!() }", False),
        ("check(out, min_out);", False),
        ("pay(out, min_out);", True),
        ("token.transfer(a, b, min_out);", True),
        ("token.transfer(a, b, &min_out);", True),
        ("let x = debt.min(min_out);", True),
        ("let x = total - min_out;", True),
        ("if out < min_out { panic!() } let x = min_out;", True),
    ],
)
def test_only_a_bound_that_is_just_compared_is_skipped(  # type: ignore[no-untyped-def]
    make_crate, use: str, flagged: bool
) -> None:
    body = f"a: Address, amount: i128, min_out: i128) {{ a.require_auth(); {use} {WRITE} }}"
    helpers = """}
    fn check(out: i128, min_out: i128) { if out < min_out { panic!() } }
    fn pay(out: i128, min_out: i128) { token.transfer(a, b, &min_out); }
    mod tail {"""
    found = scan(load_crate(make_crate(f"pub fn swap(env: Env, {body}{helpers}")))
    signs = [f.param for f in found if f.rule == "unchecked-sign"]
    assert signs == ["amount", "min_out"] if flagged else signs == ["amount"]
