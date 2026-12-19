import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from auditdesk import server
from auditdesk.config import Policy
from auditdesk.store import Store


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    store = Store(tmp_path / "test.db")
    monkeypatch.setattr(server, "Store", lambda: store)
    monkeypatch.setattr(server, "DATA_DIR", tmp_path)
    monkeypatch.setattr("auditdesk.engine.DATA_DIR", tmp_path)
    monkeypatch.setattr(server, "connect", lambda *_: None)
    return TestClient(server.create_app(Policy.load()), base_url="http://localhost")


def wait(client: TestClient) -> dict[str, Any]:
    for _ in range(100):
        state = client.get("/api/state").json()
        if not state["busy"]:
            return dict(state)
        time.sleep(0.1)
    raise AssertionError("still busy")


def test_page_and_empty_state(client: TestClient) -> None:
    assert "AuditDesk" in client.get("/").text
    state = client.get("/api/state").json()
    assert state["runs"] == [] and state["treasury"] is None


def test_other_sites_cannot_spend_or_freeze(client: TestClient) -> None:
    assert client.post("/api/runs", json={}).status_code == 403
    assert client.post("/api/agents/lead/freeze").status_code == 403
    assert client.get("/api/state", headers={"Host": "evil.example"}).status_code == 400


def test_freeze_needs_a_known_agent_and_a_treasury(client: TestClient) -> None:
    ours = {"X-AuditDesk": "1"}
    assert client.post("/api/agents/nobody/freeze", headers=ours).status_code == 404
    assert client.post("/api/agents/lead/freeze", headers=ours).status_code == 409


def test_a_bad_folder_is_explained(client: TestClient, tmp_path: Path) -> None:
    order = {"target": str(tmp_path / "missing"), "offline": True}
    headers = {"X-AuditDesk": "1"}
    assert client.post("/api/runs", json=order, headers=headers).status_code == 202
    state = wait(client)
    assert "is not a folder" in state["notice"]
    assert state["runs"][0]["status"] == "failed"
    log = client.get("/api/runs/1/log").text
    assert "event: end" in log
    assert client.get("/api/runs/1/pack").status_code == 404


def test_pack_files_cannot_escape_the_folder(client: TestClient, tmp_path: Path) -> None:
    store = server.Store()
    run = store.start_run("x", "mock", "offline")
    folder = tmp_path / "pack"
    folder.mkdir()
    (folder / "README.md").write_text("hello")
    (tmp_path / "secret.txt").write_text("no")
    store.finish_run(run, "done", str(folder))
    assert client.get(f"/api/runs/{run}/pack/README.md").text == "hello"
    assert client.get(f"/api/runs/{run}/pack/..%2Fsecret.txt").status_code == 404
    assert client.get(f"/api/runs/{run}/pack.zip").content[:2] == b"PK"
