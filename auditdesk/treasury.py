"""Typed client for the treasury contract."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from stellar_sdk import scval
from stellar_sdk.address import Address

from .chain import Chain, ChainError, Receipt, Refused
from .config import AGENTS, WASM_FILE, Keys, Policy, save_treasury_id, stroops, treasury_id

JOB_STATUS = ("Open", "Submitted", "Passed", "Failed", "Paid", "Refunded")


class Treasury:
    def __init__(self, chain: Chain, keys: Keys, contract_id: str) -> None:
        self.chain = chain
        self.keys = keys
        self.id = contract_id

    def _call(self, signer: str, fn: str, *args: Any) -> Receipt:
        return self.chain.invoke(self.keys[signer], self.id, fn, list(args))

    def _view(self, fn: str, *args: Any) -> Any:
        return self.chain.view(self.keys["admin"], self.id, fn, list(args))

    def _addr(self, name: str) -> Any:
        return scval.to_address(self.keys.address(name))

    # ---- Admin ----------------------------------------------------------

    def add_agent(self, name: str, daily_cap: int) -> Receipt:
        return self._call(
            "admin",
            "add_agent",
            self._addr(name),
            scval.to_symbol(name),
            scval.to_int128(daily_cap),
        )

    def set_payees(self, name: str, payees: list[str]) -> Receipt:
        listed = scval.to_vec([self._addr(p) for p in payees])
        return self._call("admin", "set_payees", self._addr(name), listed)

    def set_reviewer(self, name: str) -> Receipt:
        return self._call("admin", "set_reviewer", self._addr(name))

    def set_frozen(self, name: str, frozen: bool) -> Receipt:
        return self._call("admin", "freeze" if frozen else "unfreeze", self._addr(name))

    # ---- Engagements and jobs -------------------------------------------

    def open_engagement(self, amount: int, scope_hash: bytes) -> Receipt:
        return self._call(
            "client",
            "open_engagement",
            self._addr("client"),
            self._addr("lead"),
            scval.to_int128(amount),
            scval.to_bytes(scope_hash),
        )

    def close_engagement(self, eng_id: int) -> Receipt:
        return self._call("lead", "close_engagement", scval.to_uint64(eng_id))

    def reclaim_engagement(self, eng_id: int) -> Receipt:
        return self._call("client", "reclaim_engagement", scval.to_uint64(eng_id))

    def _post_args(
        self, eng_id: int, hirer: str, worker: str, amount: int, spec: bytes
    ) -> list[Any]:
        return [
            scval.to_uint64(eng_id),
            self._addr(hirer),
            self._addr(worker),
            scval.to_int128(amount),
            scval.to_bytes(spec),
        ]

    def post_job(
        self, eng_id: int, worker: str, amount: int, spec_hash: bytes, hirer: str = "lead"
    ) -> Receipt:
        return self._call(
            hirer, "post_job", *self._post_args(eng_id, hirer, worker, amount, spec_hash)
        )

    def post_job_expecting_refusal(
        self, eng_id: int, worker: str, amount: int, spec_hash: bytes, hirer: str
    ) -> tuple[Refused, str]:
        """Try a hire the rules forbid. Returns the refusal and its failed transaction."""
        args = self._post_args(eng_id, hirer, worker, amount, spec_hash)
        try:
            self.chain.invoke(self.keys[hirer], self.id, "post_job", args)
        except Refused as refusal:
            storage = [
                scval.to_enum("Agent", self._addr(hirer)),
                scval.to_enum("Payees", self._addr(hirer)),
                scval.to_enum("Agent", self._addr(worker)),
                scval.to_enum("Engagement", scval.to_uint64(eng_id)),
            ]
            tx_hash = self.chain.submit_refused(
                self.keys[hirer], self.id, "post_job", args, storage
            )
            return refusal, tx_hash
        raise ChainError(f"the treasury accepted a job {hirer} should not be able to post")

    def submit_job(self, job_id: int, worker: str, result_hash: bytes) -> Receipt:
        return self._call(
            worker,
            "submit_job",
            scval.to_uint64(job_id),
            self._addr(worker),
            scval.to_bytes(result_hash),
        )

    def review_job(self, job_id: int, passed: bool, evidence_hash: bytes) -> Receipt:
        return self._call(
            "reviewer",
            "review_job",
            scval.to_uint64(job_id),
            scval.to_bool(passed),
            scval.to_bytes(evidence_hash),
        )

    def approve_job(self, job_id: int) -> Receipt:
        return self._call("lead", "approve_job", scval.to_uint64(job_id))

    def reject_job(self, job_id: int) -> Receipt:
        return self._call("lead", "reject_job", scval.to_uint64(job_id))

    # ---- Views ----------------------------------------------------------

    def agent(self, name: str) -> dict[str, Any]:
        return dict(self._view("get_agent", self._addr(name)))

    def budget_left(self, name: str) -> int:
        return int(self._view("budget_left", self._addr(name)))

    def engagement(self, eng_id: int) -> dict[str, Any]:
        return dict(self._view("get_engagement", scval.to_uint64(eng_id)))

    def job(self, job_id: int) -> dict[str, Any]:
        return dict(self._view("get_job", scval.to_uint64(job_id)))

    def token_balance(self, token: str, holder: str | None = None) -> int:
        who = scval.to_address(holder or self.id)
        return int(self.chain.view(self.keys["admin"], token, "balance", [who]))


def connect(policy: Policy, keys: Keys) -> Treasury | None:
    """The treasury from .env, or None when there is none on the network yet."""
    contract_id = treasury_id()
    if not contract_id:
        return None
    treasury = Treasury(make_chain(policy), keys, contract_id)
    try:
        for name in AGENTS:
            treasury.agent(name)
        return treasury
    except (Refused, ChainError):
        # Testnet is wiped a few times a year; setup then rebuilds everything.
        # Connection errors are not caught: an outage must not cause a redeploy.
        return None


def make_chain(policy: Policy) -> Chain:
    n = policy.network
    return Chain(n["rpc_url"], n["passphrase"], n["friendbot_url"])


def setup(policy: Policy, keys: Keys, say: Callable[[str], None] = print) -> Treasury:
    """Fund the accounts, deploy a treasury and write the policy into it."""
    chain = make_chain(policy)
    for name, pair in keys.pairs.items():
        if not chain.exists(pair.public_key):
            say(f"funding {name} {pair.public_key}")
            chain.fund(pair.public_key)
    say("deploying the treasury")
    receipt = chain.deploy(
        keys["admin"],
        WASM_FILE.read_bytes(),
        [scval.to_address(keys.address("admin")), scval.to_address(policy.token)],
    )
    value = receipt.value
    contract_id = value.address if isinstance(value, Address) else str(value)
    treasury = Treasury(chain, keys, contract_id)
    for name in AGENTS:
        rules = policy.agents[name]
        say(f"registering {name}, cap {rules['daily_cap']} a day")
        treasury.add_agent(name, stroops(rules["daily_cap"]))
    for name in AGENTS:
        if policy.agents[name]["payees"]:
            treasury.set_payees(name, policy.agents[name]["payees"])
    treasury.set_reviewer("reviewer")
    save_treasury_id(contract_id)
    say(f"treasury ready: {contract_id} (deploy tx {receipt.tx_hash})")
    return treasury
