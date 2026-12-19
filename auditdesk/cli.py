"""Command line: setup, audit, demo, status, freeze, reclaim and serve."""

from __future__ import annotations

import argparse
import hashlib
import sys

from .brain import choose
from .chain import ChainError, Refused
from .config import AGENTS, DATA_DIR, SAMPLE, Keys, Policy, stroops, units
from .engine import EngagementFailed, Engine
from .offline import OfflineTreasury
from .store import Store
from .treasury import Treasury, connect, setup


def rogue_attempts(engine: Engine, treasury: Treasury) -> None:
    """The Rogue tries to spend the engagement's money in every way it can think of."""

    def attempt(text: str, worker: str, amount: float) -> None:
        refusal, tx = treasury.post_job_expecting_refusal(
            engine.eng_id, worker, stroops(amount), hashlib.sha256(text.encode()).digest(), "rogue"
        )
        engine.say(
            "rogue", "refused", f"{text}: refused, {refusal.name}", tx,
            error=refusal.name, code=refusal.code,
        )  # fmt: skip

    attempt("tried to spend 500", "scanner", 500)
    attempt("tried to pay an account not on its list", "client", 1)
    attempt("tried to use the Lead's pot", "scanner", 1)
    frozen = treasury.set_frozen("rogue", True)
    engine.say("admin", "frozen", "froze the rogue", frozen.tx_hash)
    attempt("tried again while frozen", "scanner", 1)
    thawed = treasury.set_frozen("rogue", False)
    engine.say("admin", "unfrozen", "unfroze the rogue for the next demo", thawed.tx_hash)


def _treasury(policy: Policy, keys: Keys) -> Treasury:
    return connect(policy, keys) or setup(policy, keys)


def _audit(args: argparse.Namespace, policy: Policy) -> None:
    brain = choose(args.brain)
    print(f"notes by: {brain.name}")
    online = None if args.offline else _treasury(policy, Keys.load_or_create())
    engine = Engine(online or OfflineTreasury(), policy, brain, Store(), DATA_DIR / "work")
    engine.listeners.append(
        lambda agent, text, tx: print(f"{agent:>9}  {text}" + (f"  [{tx[:10]}]" if tx else ""))
    )
    rogue = online if args.rogue else None
    pack = engine.run(args.target, (lambda e: rogue_attempts(e, rogue)) if rogue else None)
    print(f"\nreadiness pack: {pack}")
    if online:
        print(f"treasury: {policy.network['explorer']}/contract/{online.id}")


def _status(args: argparse.Namespace, policy: Policy) -> None:
    treasury = connect(policy, Keys.load_or_create())
    if not treasury:
        sys.exit("no treasury yet, run: auditdesk setup")
    print(f"treasury {treasury.id}, holding {units(treasury.token_balance(policy.token))}")
    for name in AGENTS:
        a = treasury.agent(name)
        left = units(treasury.budget_left(name))
        print(
            f"{name:>9}  cap {units(a['daily_cap']):>4}  left {left:>4}"
            f"  jobs paid {a['jobs_done']}{'  FROZEN' if a['frozen'] else ''}"
        )


def _freeze(args: argparse.Namespace, policy: Policy) -> None:
    receipt = _treasury(policy, Keys.load_or_create()).set_frozen(
        args.agent, args.command == "freeze"
    )
    print(f"{args.command} {args.agent}: {policy.network['explorer']}/tx/{receipt.tx_hash}")


def _reclaim(args: argparse.Namespace, policy: Policy) -> None:
    receipt = _treasury(policy, Keys.load_or_create()).reclaim_engagement(args.engagement)
    print(f"client got back {units(receipt.value)} ({receipt.tx_hash})")


def _serve(args: argparse.Namespace, policy: Policy) -> None:
    import uvicorn

    from .server import create_app

    print(f"dashboard: http://127.0.0.1:{args.port}")
    uvicorn.run(create_app(policy), host="127.0.0.1", port=args.port, log_level="warning")


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="auditdesk", description=__doc__)
    commands = p.add_subparsers(dest="command", required=True)

    s = commands.add_parser("setup", help="create keys, deploy a treasury and register the agents")
    s.set_defaults(run=lambda a, policy: setup(policy, Keys.load_or_create()))

    audit = commands.add_parser("audit", help="check a Soroban contract")
    audit.add_argument("target", help="folder, or https://github.com/owner/repo")
    audit.add_argument("--offline", action="store_true", help="no network and no payments")
    audit.set_defaults(run=_audit, rogue=False)

    demo = commands.add_parser("demo", help="check the sample vault and let the Rogue misbehave")
    demo.set_defaults(run=_audit, rogue=True, target=str(SAMPLE), offline=False)
    for sub in (audit, demo):
        sub.add_argument("--brain", choices=("auto", "ollama", "mock"), default="auto")

    commands.add_parser("status", help="budgets and reputation").set_defaults(run=_status)
    for name in ("freeze", "unfreeze"):
        f = commands.add_parser(name, help=f"{name} an agent")
        f.add_argument("agent", choices=AGENTS)
        f.set_defaults(run=_freeze)
    reclaim = commands.add_parser("reclaim", help="client takes money back after seven days")
    reclaim.add_argument("engagement", type=int)
    reclaim.set_defaults(run=_reclaim)
    serve = commands.add_parser("serve", help="open the dashboard")
    serve.add_argument("--port", type=int, default=8787)
    serve.set_defaults(run=_serve)
    return p


def main() -> None:
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
    args = parser().parse_args()
    try:
        args.run(args, Policy.load())
    except (ChainError, Refused, EngagementFailed, ValueError, RuntimeError) as exc:
        sys.exit(f"error: {exc}")


if __name__ == "__main__":
    main()
