"""The scanner's five rule checks.

Rules only raise suspicions. Whether a suspicion is worth money is decided by
the proof-of-concept test written for it (see `poc.py`).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import asdict, dataclass
from typing import Any

from .source import Crate, Function

SEVERITIES = ("critical", "high", "medium", "low")
_SIGNED = {"i128", "i64", "i32"}
_BOUND = re.compile(r"^(min|max)_|_(min|max)$")
# Names of functions that are usually open on purpose. Any other name stays critical.
_HARMLESS = re.compile(r"^(inc|incr|increment|bump|ping)(_count(er)?)?$")
_LASTING = re.compile(
    r"balance|lock|share|stake|deposit|admin|owner|debt|collateral|vest|escrow|total|position",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Finding:
    id: str
    rule: str
    severity: str
    title: str
    contract: str
    function: str
    param: str | None
    file: str
    line: int
    why: str
    fix: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class _Hit:
    function: Function
    title: str
    param: str | None = None
    severity: str | None = None
    """Replaces the rule's severity."""


def _callable(crate: Crate) -> Iterator[Function]:
    """Entry points anyone can call. Only the host runs `__constructor` and `__check_auth`."""
    return (f for f in crate.entry_points if not f.name.startswith("__"))


def _missing_auth(crate: Crate) -> Iterator[_Hit]:
    for f in _callable(crate):
        if not f.changes_state or f.auth or f.is_init:
            continue
        counter = (
            _HARMLESS.search(f.name)
            and not f.moves_tokens
            and not any("Address" in p.type for p in f.params)
        )
        # Still reported: only a person can say whether it is meant to be open.
        severity = "low" if counter else None
        yield _Hit(f, f"`{f.name}` changes state without asking for a signature", None, severity)


def _reinitialisation(crate: Crate) -> Iterator[_Hit]:
    for f in crate.entry_points:
        guarded = re.search(r"\.\s*has\s*\(|is_some\s*\(|initiali[sz]ed", crate.reachable_code(f))
        if f.is_init and f.writes and not guarded:
            yield _Hit(f, f"`{f.name}` can be called again after setup")


def _unchecked_sign(crate: Crate) -> Iterator[_Hit]:
    for f in _callable(crate):
        if not f.changes_state:
            continue
        for p in f.params:
            if p.type not in _SIGNED or _is_bound(crate, f, p.name):
                continue
            if not _sign_is_checked(f, p.name):
                yield _Hit(f, f"`{f.name}` accepts a negative `{p.name}`", p.name)


def _is_bound(crate: Crate, f: Function, param: str) -> bool:
    """Whether this is a slippage bound: named like one and only ever compared.

    A negative bound gives up the caller's own protection and takes nothing from anybody.
    """
    return bool(_BOUND.search(param)) and _only_compared(crate, f, param, frozenset())


def _only_compared(crate: Crate, f: Function, param: str, seen: frozenset[str]) -> bool:
    code = re.sub(rf"\b{re.escape(param)}\s*:\s*\w+", "", f.code)
    for use in re.finditer(rf"\b{re.escape(param)}\b", code):
        before, after = code[: use.start()].rstrip(), code[use.end() :].lstrip()
        if re.search(r"[^<>=-][<>]=?$", before) or re.match(r"[<>]=?[^<>=]", after):
            continue
        if before[-1:] not in ("(", ",") or after[:1] not in (",", ")"):
            return False
        # Handed to another function: follow it there if it keeps its name.
        helpers = [
            g
            for g in crate.functions
            if g.name not in seen | {f.name}
            and any(p.name == param for p in g.params)
            and re.search(rf"(?<!\.)\b{re.escape(g.name)}\s*\(", code)
        ]
        if not helpers or not all(
            _only_compared(crate, g, param, seen | {f.name}) for g in helpers
        ):
            return False
    return True


def _sign_is_checked(f: Function, param: str) -> bool:
    name = re.escape(param)
    compared = rf"\b{name}\s*(<=|<|>=|>)\s*&?(0|1)\b|\b(0|1)\s*(<=|<|>=|>)\s*{name}\b"
    helper = rf"\w*(check|require|assert|valid|ensure|positive)\w*!?\s*\([^;]*\b{name}\b"
    method = rf"\b{name}\s*\.\s*(is_negative|is_positive|signum)\b"
    return bool(re.search(f"{compared}|{helper}|{method}", f.code))


def _expiring_state(crate: Crate) -> Iterator[_Hit]:
    for f in _callable(crate):
        # Matched on the function itself, so that a shared helper is reported once per caller.
        for stored in re.finditer(
            r"\.\s*temporary\s*\(\s*\)\s*\.\s*set\s*\(\s*&?([^;]*?)\)\s*;", crate.reachable_code(f)
        ):
            key = stored.group(1).split(",")[0]
            if _LASTING.search(key):
                label = re.sub(r"\s+", "", key).split("(")[0].split("::")[-1]
                yield _Hit(f, f"`{f.name}` keeps `{label}` in storage that expires")
                break


def _overflow(crate: Crate) -> Iterator[_Hit]:
    # With overflow checks on, only multiplication is worth a look. Without them any
    # arithmetic on caller-controlled numbers can wrap.
    operators = r"\*" if crate.overflow_checks else r"[-+*]"
    for f in _callable(crate):
        for p in f.params:
            if p.type not in _SIGNED:
                continue
            name = re.escape(p.name)
            raw = rf"\b{name}\s*{operators}=?\s*[\w(]|[\w)]\s*{operators}=?\s*{name}\b"
            if re.search(raw, f.code):
                yield _Hit(f, f"`{f.name}` may overflow on a large `{p.name}`", p.name)


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    check: Callable[[Crate], Iterator[_Hit]]
    why: str
    fix: str


RULES = (
    Rule(
        "missing-auth",
        "critical",
        _missing_auth,
        "Anyone can send this call, so anyone can change the contract's stored data or move "
        "its tokens.",
        "Load the account that is allowed to do this from storage and call `require_auth()` "
        "on it before the first write.",
    ),
    Rule(
        "reinitialisation",
        "critical",
        _reinitialisation,
        "Whoever calls it later replaces the settings made at launch, including the admin, "
        "and takes the contract over.",
        "Move the setup into `__constructor`, which runs once at deployment, or return an "
        "error when the admin key already exists.",
    ),
    Rule(
        "unchecked-sign",
        "high",
        _unchecked_sign,
        "Signed amounts can be negative. A negative transfer or withdrawal runs the "
        "arithmetic backwards and takes value from the other side.",
        "Return an error when the amount is zero or less, before any storage is read or written.",
    ),
    Rule(
        "expiring-state",
        "medium",
        _expiring_state,
        "Temporary entries are deleted for good when their time to live runs out, so this "
        "record silently disappears and the contract behaves as if it never existed.",
        "Keep the record in persistent storage and extend its time to live whenever it is used.",
    ),
    Rule(
        "overflow",
        "high",
        _overflow,
        "If the arithmetic wraps around, a huge input turns into a small or negative result.",
        "Use `checked_mul`, `checked_add` and `checked_sub` and return an error on `None`, and "
        "keep `overflow-checks = true` in the release profile.",
    ),
)


def scan(crate: Crate) -> list[Finding]:
    """All rule hits, worst first, with stable ids."""
    hits = [
        (hit.severity or rule.severity, rule, hit) for rule in RULES for hit in rule.check(crate)
    ]
    hits.sort(key=lambda h: (SEVERITIES.index(h[0]), h[2].function.file, h[2].function.line))
    return [
        Finding(
            id=f"AD-{number:02}",
            rule=rule.id,
            severity=severity,
            title=hit.title,
            contract=hit.function.contract or "",
            function=hit.function.name,
            param=hit.param,
            file=hit.function.file,
            line=hit.function.line,
            why=rule.why,
            fix=rule.fix,
        )
        for number, (severity, rule, hit) in enumerate(hits, 1)
    ]
