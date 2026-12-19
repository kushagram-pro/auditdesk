"""Writes docs/index.html: the dashboard replaying one finished run, for GitHub Pages.

    uv run python scripts/export_page.py RUN_ID

Every answer the dashboard's server gives for that run is stored in the page, so
it needs no server. Starting checks and freezing agents is left out.
"""

import json
import re
import sys

from fastapi.testclient import TestClient

from auditdesk.config import ROOT, Policy
from auditdesk.server import PAGE, create_app

SHIM = """<style>#order, #order + p, .agent button, #files a, #runs { display: none !important; }
#recorded { margin: 22px 0 0; padding: 12px 16px;
  background: var(--sheet); border-radius: 4px; }</style>
<script>
const RECORDED = DATA;
window.fetch = async url => {
  const body = RECORDED[decodeURIComponent(url)];
  return new Response(body ?? "", {status: body === undefined ? 404 : 200});
};
window.EventSource = class {
  constructor(url) {
    setTimeout(() => {
      for (const entry of RECORDED[url].entries) this.onmessage({data: JSON.stringify(entry)});
      this.end({data: JSON.stringify(RECORDED[url].run)});
    });
  }
  addEventListener(name, callback) { this.end = callback; }
  close() {}
};
</script>
"""
BANNER = """<p id="recorded">This is a recording of a real check on Stellar testnet,
finished on DATE. Every transaction link opens the public ledger. To check your own contract,
<a href="https://github.com/kushagram-pro/auditdesk#run-it">run AuditDesk on your computer</a>.</p>
"""


def main() -> None:
    run_id = int(sys.argv[1])
    client = TestClient(create_app(Policy.load()), base_url="http://localhost")

    def get(url: str) -> str:
        reply = client.get(url)
        reply.raise_for_status()
        return reply.text

    state = json.loads(get("/api/state"))
    if not state["treasury"] or not state["agents"]:
        sys.exit("could not read the treasury, try again")
    run = next(r for r in state["runs"] if r["id"] == run_id)
    if run["status"] != "done":
        sys.exit("that run did not finish")
    # Folders on this computer are nobody else's business.
    run = run | {"target": re.split(r"[\\/]", run["target"])[-1], "pack": "pack"}
    base = f"/api/runs/{run_id}"
    log = get(f"{base}/log").split("event: end")[0]
    entries = [json.loads(line[6:]) for line in log.splitlines() if line.startswith("data: ")]
    for entry in entries:
        entry["data"].pop("path", None)
    names = json.loads(get(f"{base}/pack"))
    recorded = {
        "/api/state": json.dumps(state | {"runs": [run], "busy": False, "notice": ""}),
        f"{base}/log": {"entries": entries, "run": run},
        f"{base}/chain": get(f"{base}/chain"),
        f"{base}/pack": json.dumps(names),
        **{f"{base}/pack/{name}": get(f"{base}/pack/{name}") for name in names},
    }
    data = json.dumps(recorded).replace("<", "\\u003c")
    page = PAGE.read_text(encoding="utf-8")
    page = page.replace("</head>", SHIM.replace("DATA", data) + "</head>")
    banner = BANNER.replace("DATE", run["finished"][:10])
    page = page.replace("  </header>", "  </header>\n  " + banner, 1)
    (ROOT / "docs" / "index.html").write_text(page, encoding="utf-8")
    (ROOT / "docs" / ".nojekyll").touch()


if __name__ == "__main__":
    main()
