from pathlib import Path

import pytest

CARGO = """[package]
name = "client"
version = "0.1.0"
edition = "2021"
[lib]
crate-type = ["cdylib"]
[dependencies]
soroban-sdk = "30.1"
[profile.release]
overflow-checks = {checks}
"""


@pytest.fixture
def make_crate(tmp_path: Path):  # type: ignore[no-untyped-def]
    """Writes a throwaway crate whose contract `C` has the given functions."""

    def build(functions: str, helpers: str = "", checks: bool = True) -> Path:
        (tmp_path / "src").mkdir(exist_ok=True)
        (tmp_path / "Cargo.toml").write_text(CARGO.format(checks=str(checks).lower()))
        (tmp_path / "src/lib.rs").write_text(
            f"#[contract]\npub struct C;\n#[contractimpl]\nimpl C {{\n{functions}\n}}\n{helpers}\n"
        )
        return tmp_path

    return build
