.PHONY: demo demo-mock serve test lint wasm

demo:            ## full engagement on testnet, prose by Ollama when it is running
	uv run auditdesk demo

demo-mock:       ## the same without a language model
	uv run auditdesk demo --brain mock

serve:           ## dashboard on http://127.0.0.1:8787
	uv run auditdesk serve

test:
	cargo test
	uv run pytest

lint:
	cargo fmt --check
	cargo clippy --all-targets -- -D warnings
	uv run ruff check .
	uv run ruff format --check .
	uv run mypy auditdesk

wasm:            ## rebuild the treasury that setup deploys
	stellar contract build --out-dir wasm
