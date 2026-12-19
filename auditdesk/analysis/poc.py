"""Writes one Rust proof-of-concept test per finding.

Each test attacks the real contract in the Soroban test host and checks what
happened to its storage, so a suspicion only counts when the attack works. A
test passes while the bug exists and fails once it is fixed.
"""

from __future__ import annotations

import re

from .rules import Finding
from .source import Crate, Function, Param

MODULE = "auditdesk_poc"
MARKER = "AUDITDESK"

_TOKEN = re.compile(r"token|asset|currency|usdc|xlm|native", re.IGNORECASE)
_VICTIM = re.compile(
    r"^(from|user|owner|sender|depositor|account|who|holder|spender|caller|staker)$"
)
_TIME = re.compile(r"until|deadline|expir|time|unlock|_at$|end|start", re.IGNORECASE)
_WARM_UP = re.compile(r"deposit|stake|supply|fund|mint|provide", re.IGNORECASE)
_INTEGERS = {"i32", "i64", "i128", "u32", "u64", "u128"}


class CannotWrite(ValueError):
    """The function needs an argument the generator does not know how to build."""


def test_name(finding: Finding) -> str:
    return f"{finding.id.lower().replace('-', '_')}_{finding.rule.replace('-', '_')}"


def write_tests(crate: Crate, findings: list[Finding]) -> tuple[str, dict[str, str]]:
    """The test module for `findings`, plus the reason for each one left out."""
    tests, skipped = [], {}
    for finding in findings:
        try:
            tests.append(_Writer(crate, finding).test())
        except CannotWrite as reason:
            skipped[finding.id] = str(reason)
    contracts = dict.fromkeys(f.contract for f in findings if f.id not in skipped)
    worlds = []
    for contract in contracts:
        try:
            worlds.append(_world(crate, contract))
        except CannotWrite as reason:
            lost = [f.id for f in findings if f.contract == contract and f.id not in skipped]
            skipped.update({i: f"cannot set the contract up: {reason}" for i in lost})
            tests = [t for t in tests if f"{contract}World::new()" not in t]
    imports = "\n".join(f"use {m}::*;" for m in crate.modules)
    return _PRELUDE.replace("//IMPORTS", imports) + "\n".join(worlds + tests), skipped


def _client(contract: str) -> str:
    return f"{contract}Client"


def _world(crate: Crate, contract: str) -> str:
    entry = crate.entry(contract)
    constructor = next((f for f in entry if f.name == "__constructor"), None)
    init = next((f for f in entry if f.is_init), None)
    args = [_value(crate, p, "setup") for p in constructor.params] if constructor else []
    constructor_args = f"({''.join(a + ', ' for a in args)})"
    steps = []
    if init:
        steps.append(f"let _ = w.client().try_{init.name}({_args(crate, init, 'setup')});")
    for f in entry:
        if _WARM_UP.search(f.name) and f.changes_state and not f.is_init:
            try:
                steps.append(f"let _ = w.client().try_{f.name}({_args(crate, f, 'normal')});")
            except CannotWrite:
                continue
    return (
        _WORLD.replace("CONTRACT_ARGS", constructor_args)
        .replace("CONTRACT", contract)
        .replace("//STEPS", "\n        ".join(steps))
    )


def _args(crate: Crate, f: Function, mood: str, override: dict[str, str] | None = None) -> str:
    override = override or {}
    values = [override.get(p.name) or _value(crate, p, mood) for p in f.params]
    return ", ".join(f"&{v}" for v in values)


def _value(crate: Crate, p: Param, mood: str) -> str:
    """A Rust expression for `p`. `mood` says who is calling: setup, normal or attack."""
    kind = p.type.lstrip("&").replace("soroban_sdk::", "").strip()
    if kind in ("Address", "MuxedAddress"):
        who = _person(p.name, mood)
        value = f"w.{who}.clone()"
        return value if kind == "Address" else f"soroban_sdk::MuxedAddress::from({value})"
    if kind in _INTEGERS:
        if kind in ("u64", "u32") and _TIME.search(p.name):
            clock = "timestamp() + 30 * 86_400" if kind == "u64" else "sequence() + 17_280"
            return f"(w.env.ledger().{clock})"
        return f"{777 if mood == 'attack' else 1_000}{kind}"
    if kind == "bool":
        return "true"
    if kind == "Symbol":
        return 'soroban_sdk::Symbol::new(&w.env, "auditdesk")'
    if kind == "String":
        return 'soroban_sdk::String::from_str(&w.env, "auditdesk")'
    if kind == "Bytes":
        return "soroban_sdk::Bytes::from_array(&w.env, &[7; 8])"
    if match := re.fullmatch(r"BytesN\s*<\s*(\d+)\s*>", kind):
        return f"soroban_sdk::BytesN::<{match[1]}>::from_array(&w.env, &[7; {match[1]}])"
    if match := re.fullmatch(r"Option\s*<(.+)>", kind):
        return f"Some({_value(crate, Param(p.name, match[1].strip()), mood)})"
    if match := re.fullmatch(r"Vec\s*<(.+)>", kind):
        item = _value(crate, Param(p.name, match[1].strip()), mood)
        return f"soroban_sdk::vec![&w.env, {item}]"
    if known := crate.types.get(kind):
        if known.fields:
            inner = ", ".join(f"{f.name}: {_value(crate, f, mood)}" for f in known.fields)
            return f"{kind} {{ {inner} }}"
        if known.unit_variants:
            return f"{kind}::{known.unit_variants[0]}"
    raise CannotWrite(f"no example value for `{p.name}: {p.type}`")


def _person(name: str, mood: str) -> str:
    if _TOKEN.search(name):
        return "token"
    if mood == "setup":
        return "admin"
    if _VICTIM.match(name):
        return "alice"
    return "mallory" if mood == "attack" else "bob"


class _Writer:
    def __init__(self, crate: Crate, finding: Finding) -> None:
        self.crate = crate
        self.finding = finding
        self.function = next(f for f in crate.entry(finding.contract) if f.name == finding.function)

    def test(self) -> str:
        body = getattr(self, "_" + self.finding.rule.replace("-", "_"))()
        indented = "\n".join(f"    {line}" if line else "" for line in body.strip().splitlines())
        f = self.finding
        return (
            f"\n/// {f.id} ({f.severity}): {f.title}.\n"
            f"/// {f.file}:{f.line}\n"
            f"#[test]\nfn {test_name(f)}() {{\n{indented}\n}}\n"
        )

    def _try(self, mood: str, override: dict[str, str] | None = None) -> str:
        args = _args(self.crate, self.function, mood, override)
        return f"w.client().try_{self.function.name}({args})"

    def _start(self) -> str:
        return f"let w = {self.finding.contract}World::new();"

    def _verdict(self, condition: str, message: str) -> str:
        return f'verdict("{self.finding.id}", {condition}, "{message}");'

    def _missing_auth(self) -> str:
        return f"""
{self._start()}
let before = w.state();
// Nobody has signed anything from here on.
w.env.set_auths(&[]);
let accepted = matches!({self._try("attack")}, Ok(Ok(_)));
{self._verdict("accepted && w.state() != before", "an unsigned call changed the contract")}
"""

    def _reinitialisation(self) -> str:
        strangers = {
            p.name: "w.mallory.clone()"
            for p in self.function.params
            if p.type == "Address" and not _TOKEN.search(p.name)
        }
        return f"""
{self._start()}
let before = w.state();
let accepted = matches!({self._try("attack", strangers)}, Ok(Ok(_)));
// The attack only counts if the real admin did not have to sign it.
let admin_signed = w.env.auths().iter().any(|(who, _)| *who == w.admin);
{self._verdict("accepted && !admin_signed && w.state() != before", "setup ran a second time")}
"""

    def _unchecked_sign(self) -> str:
        param = next(p for p in self.function.params if p.name == self.finding.param)
        call = self._try("normal", {param.name: f"(-500{param.type})"})
        return f"""
{self._start()}
let before = w.state();
let accepted = matches!({call}, Ok(Ok(_)));
{self._verdict("accepted && w.state() != before", "a negative amount changed the books")}
"""

    def _expiring_state(self) -> str:
        return f"""
{self._start()}
let _ = {self._try("normal")};
let stored = w.temporary_entries();
w.env.ledger().with_mut(|l| {{
    l.sequence_number += 7 * 17_280;
    l.timestamp += 7 * 86_400;
}});
let left = w.temporary_entries();
{self._verdict("stored > 0 && left < stored", "the record was gone a week later")}
"""

    def _overflow(self) -> str:
        param = next(p for p in self.function.params if p.name == self.finding.param)
        returns = re.sub(r"^Result\s*<(.+),[^,]+>$", r"\1", self.function.returns).strip()
        call = self._try("normal", {param.name: "huge"})
        if returns in ("i32", "i64", "i128"):
            wrapped = f"matches!({call}, Ok(Ok(result)) if result < 0)"
        else:
            wrapped = f"matches!({call}, Ok(Ok(_))) && w.has_negative_number()"
        bits = param.type[1:]
        return f"""
// Whatever the factor is, one of these sizes makes a wrapped result negative.
let wrapped = (0..{int(bits) // 2}).any(|shift| {{
    {self._start()}
    let huge = {param.type}::MAX >> shift;
    {wrapped}
}});
{self._verdict("wrapped", "a huge input wrapped around to a negative number")}
"""


_PRELUDE = """//! Proof-of-concept tests written by AuditDesk.
//!
//! Each test attacks the contract and passes while the bug exists. After a fix
//! it should fail: turn its check around then and keep it as a regression test.
#![cfg(test)]
#![allow(unused_imports, dead_code, clippy::all)]
extern crate std;

//IMPORTS
use soroban_sdk::testutils::storage::{Instance as _, Persistent as _, Temporary as _};
use soroban_sdk::testutils::{Address as _, Ledger as _};
use soroban_sdk::xdr::ScVal;

fn verdict(id: &str, reproduced: bool, what: &str) {
    let word = if reproduced { "REPRODUCED" } else { "NOT_REPRODUCED" };
    std::println!("\\nAUDITDESK {id} {word}");
    assert!(reproduced, "{id}: not reproduced, expected that {what}");
}

fn negative(value: &ScVal) -> bool {
    match value {
        ScVal::I32(n) => *n < 0,
        ScVal::I64(n) => *n < 0,
        ScVal::I128(n) => n.hi < 0,
        ScVal::Vec(Some(items)) => items.iter().any(negative),
        ScVal::Map(Some(items)) => items.iter().any(|e| negative(&e.val)),
        _ => false,
    }
}
"""

_WORLD = """
/// A freshly deployed contract, set up by `admin`, with funded users.
struct CONTRACTWorld {
    env: soroban_sdk::Env,
    id: soroban_sdk::Address,
    token: soroban_sdk::Address,
    admin: soroban_sdk::Address,
    alice: soroban_sdk::Address,
    bob: soroban_sdk::Address,
    mallory: soroban_sdk::Address,
}

impl CONTRACTWorld {
    fn new() -> Self {
        let env = soroban_sdk::Env::default();
        env.mock_all_auths_allowing_non_root_auth();
        env.ledger().with_mut(|l| {
            l.timestamp = 1_766_000_000;
            l.sequence_number = 1_000;
            l.min_persistent_entry_ttl = 1_000_000;
            l.max_entry_ttl = 6_000_000;
        });
        let person = || soroban_sdk::Address::generate(&env);
        let (admin, alice, bob, mallory) = (person(), person(), person(), person());
        let token = env.register_stellar_asset_contract_v2(admin.clone()).address();
        let mut w = Self { id: token.clone(), env, token, admin, alice, bob, mallory };
        w.id = w.env.register(CONTRACT, CONTRACT_ARGS);
        let mint = soroban_sdk::token::StellarAssetClient::new(&w.env, &w.token);
        for who in [&w.alice, &w.bob, &w.id] {
            mint.mint(who, &1_000_000);
        }
        //STEPS
        w
    }

    fn client(&self) -> CONTRACTClient<'_> {
        CONTRACTClient::new(&self.env, &self.id)
    }

    /// Everything the contract stores, and the tokens it holds.
    fn state(&self) -> (std::vec::Vec<ScVal>, i128) {
        let stored = self.env.as_contract(&self.id, || {
            let s = self.env.storage();
            [s.instance().all(), s.persistent().all(), s.temporary().all()]
                .iter()
                .map(|m| ScVal::try_from(m).unwrap())
                .collect()
        });
        let held = soroban_sdk::token::TokenClient::new(&self.env, &self.token).balance(&self.id);
        (stored, held)
    }

    fn has_negative_number(&self) -> bool {
        self.state().0.iter().any(negative)
    }

    /// Temporary entries the contract can still read.
    fn temporary_entries(&self) -> usize {
        self.env.as_contract(&self.id, || {
            let s = self.env.storage().temporary();
            s.all().keys().iter().filter(|key| s.has(key)).count()
        })
    }
}
"""
