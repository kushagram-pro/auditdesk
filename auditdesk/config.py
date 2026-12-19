"""Policy file, key storage and paths."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from dotenv import dotenv_values, set_key
from stellar_sdk import Asset, Keypair

ROOT = Path(__file__).resolve().parent.parent
ENV_FILE = Path(os.environ.get("AUDITDESK_ENV", ROOT / ".env"))
DATA_DIR = Path(os.environ.get("AUDITDESK_DATA", ROOT / "data"))
WASM_FILE = ROOT / "wasm" / "treasury.wasm"
POLICY_FILE = ROOT / "config" / "policy.toml"
SAMPLE = ROOT / "samples" / "vulnerable_vault"

STROOPS = 10_000_000
AGENTS = ("lead", "scanner", "tester", "modeler", "reviewer", "rogue")
ACCOUNTS = ("admin", "client", *AGENTS)


def stroops(units: float) -> int:
    return round(units * STROOPS)


def units(amount: int) -> str:
    """Format stroops for people: 25000000 -> '2.5'."""
    return f"{amount / STROOPS:.7f}".rstrip("0").rstrip(".")


@dataclass(frozen=True)
class Policy:
    network: dict[str, str]
    engagement: dict[str, int]
    prices: dict[str, Any]
    agents: dict[str, dict[str, Any]]

    @classmethod
    def load(cls, path: Path = POLICY_FILE) -> Policy:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
        return cls(raw["network"], raw["engagement"], raw["prices"], raw["agents"])

    @property
    def token(self) -> str:
        return self.network["token"] or Asset.native().contract_id(self.network["passphrase"])


@dataclass
class Keys:
    """Agent keys, kept only in the git-ignored .env file."""

    pairs: dict[str, Keypair] = field(default_factory=dict)

    @classmethod
    def load_or_create(cls, path: Path = ENV_FILE) -> Keys:
        values = dotenv_values(path) if path.exists() else {}
        pairs: dict[str, Keypair] = {}
        for name in ACCOUNTS:
            variable = f"{name.upper()}_SECRET"
            secret = values.get(variable)
            pair = Keypair.from_secret(secret) if secret else Keypair.random()
            if not secret:
                path.touch(mode=0o600, exist_ok=True)
                set_key(path, variable, pair.secret, quote_mode="never")
            pairs[name] = pair
        return cls(pairs)

    def __getitem__(self, name: str) -> Keypair:
        return self.pairs[name]

    def address(self, name: str) -> str:
        return self.pairs[name].public_key

    def name_of(self, address: str) -> str:
        for name, pair in self.pairs.items():
            if pair.public_key == address:
                return name
        return f"{address[:4]}…{address[-4:]}"


def treasury_id() -> str | None:
    return dotenv_values(ENV_FILE).get("TREASURY_ID") if ENV_FILE.exists() else None


def save_treasury_id(contract_id: str) -> None:
    ENV_FILE.touch(mode=0o600, exist_ok=True)
    set_key(ENV_FILE, "TREASURY_ID", contract_id, quote_mode="never")
