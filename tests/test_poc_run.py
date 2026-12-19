import subprocess
from pathlib import Path

import pytest

from auditdesk.analysis.rules import scan
from auditdesk.analysis.runner import cargo, copy_project, prove, run_tools
from auditdesk.analysis.source import load_crate
from auditdesk.config import SAMPLE


@pytest.mark.slow
def test_sample_findings_are_proved_or_dismissed(tmp_path: Path) -> None:
    crate = copy_project(load_crate(SAMPLE), tmp_path / "copy")
    tools = run_tools(crate)
    assert tools.builds and tools.tests_passed == 1 and tools.tests_failed == 0
    findings = scan(crate)
    _, run = prove(crate, findings)
    assert run.notes == {}
    assert {f.function: run.verdicts[f.id] for f in findings} == {
        "init": "reproduced",
        "set_admin": "reproduced",
        "transfer_shares": "reproduced",
        "lock": "reproduced",
        "quote_fee": "not reproduced",
    }


@pytest.mark.slow
def test_a_fixed_contract_no_longer_reproduces(tmp_path: Path) -> None:
    crate = copy_project(load_crate(SAMPLE), tmp_path / "copy")
    findings = [f for f in scan(crate) if f.rule == "missing-auth"]
    lib = crate.root / "src/lib.rs"
    text = lib.read_text(encoding="utf-8")
    signature = "pub fn set_admin(env: Env, new_admin: Address) {"
    check = (
        "let a: Address = env.storage().instance().get(&DataKey::Admin).unwrap(); a.require_auth();"
    )
    assert signature in text
    lib.write_text(text.replace(signature, signature + check), encoding="utf-8")
    _, run = prove(crate, findings)
    assert list(run.verdicts.values()) == ["not reproduced"]


def test_a_copy_inside_another_workspace_stands_alone(tmp_path: Path) -> None:
    (tmp_path / "Cargo.toml").write_text("[workspace]\nmembers = []\n")
    copy = copy_project(load_crate(SAMPLE), tmp_path / "data" / "copy")
    command = [cargo(), "metadata", "--no-deps", "--format-version", "1"]
    done = subprocess.run(command, cwd=copy.root, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
