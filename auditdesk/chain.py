"""Everything that talks to Stellar. Agents never touch the SDK directly."""

from __future__ import annotations

import re
import threading
import time
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

import httpx
from stellar_sdk import (
    Account,
    Address,
    Keypair,
    SorobanDataBuilder,
    SorobanServer,
    TransactionBuilder,
    TransactionEnvelope,
    scval,
)
from stellar_sdk import xdr as sx
from stellar_sdk.exceptions import PrepareTransactionException
from stellar_sdk.soroban_rpc import (
    EventFilter,
    EventFilterType,
    GetTransactionStatus,
    SendTransactionStatus,
)

ERRORS = {
    1: "NotAgent",
    2: "Frozen",
    3: "OverBudget",
    4: "NotAllowed",
    5: "BadStatus",
    6: "BadAmount",
    7: "PotEmpty",
    8: "NotLead",
    9: "NotWorker",
    10: "NoEngagement",
    11: "NoJob",
    12: "Closed",
    13: "JobsPending",
    14: "TooEarly",
    15: "NoReviewer",
    16: "NotReviewed",
}
BASE_FEE = 10_000
SEND_ATTEMPTS = 5


class ChainError(RuntimeError):
    """The network or RPC failed; the contract did not necessarily refuse."""


class Refused(RuntimeError):
    """The treasury contract said no."""

    def __init__(self, code: int) -> None:
        self.code = code
        self.name = ERRORS.get(code, f"Error{code}")
        super().__init__(f"treasury refused: {self.name} (#{code})")


@dataclass(frozen=True)
class Receipt:
    tx_hash: str
    value: Any


@dataclass(frozen=True)
class ChainEvent:
    name: str
    data: dict[str, Any]
    tx_hash: str
    ledger: int
    at: str


def contract_error(text: str | None) -> int | None:
    match = re.search(r"Error\(Contract, #(\d+)\)", text or "")
    return int(match.group(1)) if match else None


class Chain:
    def __init__(self, rpc_url: str, passphrase: str, friendbot_url: str) -> None:
        self.server = SorobanServer(rpc_url)
        self.passphrase = passphrase
        self.friendbot_url = friendbot_url
        # One transaction at a time per account keeps sequence numbers in order.
        self._locks: dict[str, threading.Lock] = defaultdict(threading.Lock)

    # ---- Accounts -------------------------------------------------------

    def fund(self, address: str) -> None:
        for attempt in range(SEND_ATTEMPTS):
            try:
                reply = httpx.get(self.friendbot_url, params={"addr": address}, timeout=60)
            except httpx.TransportError:
                reply = None
            if reply is not None and (reply.is_success or "already" in reply.text.lower()):
                return
            time.sleep(2 * (attempt + 1))
        raise ChainError(f"Friendbot could not fund {address}")

    def exists(self, address: str) -> bool:
        key = sx.LedgerKey(
            sx.LedgerEntryType.ACCOUNT,
            account=sx.LedgerKeyAccount(Keypair.from_public_key(address).xdr_account_id()),
        )
        return bool(self.server.get_ledger_entries([key]).entries)

    # ---- Calls ----------------------------------------------------------

    def _builder(self, source: Keypair) -> TransactionBuilder:
        account = self.server.load_account(source.public_key)
        return TransactionBuilder(account, self.passphrase, base_fee=BASE_FEE).set_timeout(60)

    def view(self, source: Keypair, contract: str, fn: str, args: list[sx.SCVal]) -> Any:
        """Read-only call: simulated, never sent."""
        # Simulation ignores the sequence number, so there is no need to look it up.
        builder = TransactionBuilder(Account(source.public_key, 0), self.passphrase, BASE_FEE)
        tx = builder.append_invoke_contract_function_op(contract, fn, args).set_timeout(60).build()
        sim = self.server.simulate_transaction(tx)
        if sim.error:
            code = contract_error(sim.error)
            raise Refused(code) if code else ChainError(sim.error[:400])
        assert sim.results
        return scval.to_native(sim.results[0].xdr)

    def invoke(self, signer: Keypair, contract: str, fn: str, args: list[sx.SCVal]) -> Receipt:
        """Simulate, sign, send and wait for one contract call.

        Raises `Refused` when the contract returns an error.
        """
        return self._submit(
            signer, lambda b: b.append_invoke_contract_function_op(contract, fn, args)
        )

    def deploy(self, signer: Keypair, wasm: bytes, constructor_args: list[sx.SCVal]) -> Receipt:
        uploaded = self._submit(signer, lambda b: b.append_upload_contract_wasm_op(wasm))
        return self._submit(
            signer,
            lambda b: b.append_create_contract_op(
                uploaded.value, signer.public_key, constructor_args
            ),
        )

    def _submit(self, signer: Keypair, add_operation: Any) -> Receipt:
        with self._locks[signer.public_key]:
            last = ""
            for attempt in range(SEND_ATTEMPTS):
                tx = add_operation(self._builder(signer)).build()
                try:
                    tx = self.server.prepare_transaction(tx)
                except PrepareTransactionException as exc:
                    error = exc.simulate_transaction_response.error
                    code = contract_error(error)
                    if code:
                        raise Refused(code) from exc
                    raise ChainError((error or str(exc))[:400]) from exc
                tx.sign(signer)
                tx_hash = self._send(tx)
                if tx_hash:
                    return self._wait(tx_hash)
                last = "network busy or sequence number stale"
                time.sleep(2 * (attempt + 1))
            raise ChainError(f"could not send transaction: {last}")

    def _send(self, tx: TransactionEnvelope) -> str | None:
        """Returns the hash once the network accepts the transaction, None to retry."""
        sent = self.server.send_transaction(tx)
        if sent.status in (SendTransactionStatus.PENDING, SendTransactionStatus.DUPLICATE):
            return sent.hash
        if sent.status == SendTransactionStatus.TRY_AGAIN_LATER:
            return None
        result = (
            sx.TransactionResult.from_xdr(sent.error_result_xdr) if sent.error_result_xdr else None
        )
        if result and result.result.code == sx.TransactionResultCode.txBAD_SEQ:
            return None
        raise ChainError(f"transaction rejected: {result.result.code.name if result else sent}")

    def _wait(self, tx_hash: str) -> Receipt:
        # An accepted transaction is never re-sent: that could pay twice.
        done = self.server.poll_transaction(tx_hash, max_attempts=60)
        if done.status != GetTransactionStatus.SUCCESS:
            raise ChainError(f"transaction {tx_hash} ended as {done.status.value}")
        assert done.result_meta_xdr
        return Receipt(tx_hash, _return_value(done.result_meta_xdr))

    def submit_refused(
        self, signer: Keypair, contract: str, fn: str, args: list[sx.SCVal], keys: list[sx.SCVal]
    ) -> str:
        """Send a call that is expected to fail, so the refusal is public.

        Simulation normally stops a refused call before it reaches the network.
        Here the footprint is written by hand (`keys` are the storage keys the
        call reads) and the transaction is recorded on-chain as failed.
        """
        instance = _contract_data(contract, sx.SCVal(sx.SCValType.SCV_LEDGER_KEY_CONTRACT_INSTANCE))
        entry = self.server.get_ledger_entries([instance]).entries[0]  # type: ignore[index]
        executable = (
            sx.LedgerEntryData.from_xdr(entry.xdr).contract_data.val.instance.executable  # type: ignore[union-attr]
        )
        code = sx.LedgerKey(
            sx.LedgerEntryType.CONTRACT_CODE,
            contract_code=sx.LedgerKeyContractCode(executable.wasm_hash),  # type: ignore[arg-type]
        )
        data = (
            SorobanDataBuilder()
            .set_read_only([instance, code, *(_contract_data(contract, k) for k in keys)])
            .set_resources(20_000_000, 100_000, 0)
            .set_resource_fee(5_000_000)
            .build()
        )
        invocation = sx.SorobanAuthorizedInvocation(
            sx.SorobanAuthorizedFunction(
                sx.SorobanAuthorizedFunctionType.SOROBAN_AUTHORIZED_FUNCTION_TYPE_CONTRACT_FN,
                contract_fn=sx.InvokeContractArgs(
                    Address(contract).to_xdr_sc_address(), sx.SCSymbol(fn.encode()), args
                ),
            ),
            [],
        )
        auth = sx.SorobanAuthorizationEntry(
            sx.SorobanCredentials(sx.SorobanCredentialsType.SOROBAN_CREDENTIALS_SOURCE_ACCOUNT),
            invocation,
        )
        with self._locks[signer.public_key]:
            tx = (
                self._builder(signer)
                .append_invoke_contract_function_op(contract, fn, args, auth=[auth])
                .set_soroban_data(data)
                .build()
            )
            tx.sign(signer)
            tx_hash = self._send(tx)
            if not tx_hash:
                raise ChainError("network busy")
            done = self.server.poll_transaction(tx_hash, max_attempts=60)
        if done.status != GetTransactionStatus.FAILED:
            raise ChainError(f"expected {tx_hash} to fail, got {done.status.value}")
        return tx_hash

    # ---- Events ---------------------------------------------------------

    def latest_ledger(self) -> int:
        return self.server.get_latest_ledger().sequence

    def events(self, contract: str, start: int) -> tuple[list[ChainEvent], int]:
        """Events since ledger `start`, and the ledger to continue from."""
        filters = [EventFilter(type=EventFilterType.CONTRACT, contractIds=[contract])]
        page = self.server.get_events(start_ledger=start, filters=filters, limit=200)
        found: list[ChainEvent] = []
        while True:
            for e in page.events:
                topics = [scval.to_native(t) for t in e.topic]
                body: Any = scval.to_native(e.value) or {}
                found.append(
                    ChainEvent(
                        name=str(topics[0]),
                        data={"topics": topics[1:], **body},
                        tx_hash=e.transaction_hash,
                        ledger=e.ledger,
                        at=e.ledger_close_at.isoformat(),
                    )
                )
            if len(page.events) < 200:
                return found, page.latest_ledger + 1
            page = self.server.get_events(filters=filters, cursor=page.cursor, limit=200)


def _contract_data(contract: str, key: sx.SCVal) -> sx.LedgerKey:
    return sx.LedgerKey(
        sx.LedgerEntryType.CONTRACT_DATA,
        contract_data=sx.LedgerKeyContractData(
            Address(contract).to_xdr_sc_address(), key, sx.ContractDataDurability.PERSISTENT
        ),
    )


def _return_value(meta_xdr: str) -> Any:
    meta = sx.TransactionMeta.from_xdr(meta_xdr)
    body = meta.v4 or meta.v3
    soroban = body.soroban_meta if body else None
    value = soroban.return_value if soroban else None
    return scval.to_native(value) if value is not None else None
