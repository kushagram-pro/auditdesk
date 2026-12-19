# AuditDesk

An AI agent company that gets Soroban smart contracts ready for a security audit. Point it at a contract and it returns an audit-readiness pack: findings, a working attack for each one, a threat model and a plan for the fixes.

The agents hire and pay each other through one treasury contract on Stellar. The contract, not the Python code, enforces a daily budget per agent, a list of who each agent may pay, and payment only after review. **A finding is paid for only when its attack works.**

**[See a recorded testnet run in your browser](https://kushagram-pro.github.io/auditdesk/)**

![The dashboard after a check of the sample vault](docs/dashboard.jpg)

## Why it exists

Stellar's [Audit Bank](https://stellar.gitbook.io/scf-handbook/supporting-programs/audit-bank/official-rules) pays for audits, but teams must arrive with tool results, a remediation plan, a STRIDE threat model and real tests. AuditDesk drafts that pack. It prepares a team for a professional audit and does not replace one.

## Run it

You need [Rust](https://rustup.rs) and [uv](https://docs.astral.sh/uv/). On Windows, Rust also needs the Visual Studio C++ build tools. No wallet, GPU, API key or Stellar CLI is needed.

    git clone https://github.com/kushagram-pro/auditdesk
    cd auditdesk
    uv run auditdesk demo --brain mock

The first run creates test accounts, funds them from Friendbot, deploys your own treasury to testnet, and then checks the sample vault. Compiling the Soroban SDK takes a few minutes the first time. With `make`, the same command is `make demo-mock`.

| Command | What it does |
| --- | --- |
| `uv run auditdesk serve` | Dashboard at http://127.0.0.1:8787 |
| `uv run auditdesk audit path/to/contract` | Check your own contract |
| `uv run auditdesk audit https://github.com/owner/repo` | Check a public repository |
| `uv run auditdesk audit path --offline` | The same pack with no network and no payments |
| `uv run auditdesk demo` | Sample vault, plus the rogue agent |
| `uv run auditdesk status` | Budgets and reputation, read from the contract |
| `uv run auditdesk freeze lead` | Kill switch for one agent |

A check compiles and runs the contract's code on your computer. Only check code you trust, or run it in a container.

`--brain auto` (the default) uses a local [Ollama](https://ollama.com) model when one is running, and rule-based text otherwise. Set `AUDITDESK_MODEL` to choose the model.

## Who does what

| Agent | Work | Paid when |
| --- | --- | --- |
| Lead | Hires, settles every job, writes the remediation plan | Not paid from the pot |
| Scanner | Runs the build, clippy, your tests and five rule checks | The scan repeats, and per finding when its attack works |
| Tester | Writes one Rust attack per finding | The tests give clear answers |
| Modeler | Writes the STRIDE threat model | Every public function and every finding is covered |
| Reviewer | Repeats the work on a fresh copy and attests the result on-chain | Every finding has a verdict |
| Rogue | Tries to steal, to show the treasury refusing | Never |

The five rules: missing authorisation, repeatable initialisation, unchecked negative amounts, lasting data in temporary storage, and arithmetic overflow.

The language model only adds notes: a question for the auditor about each function, and what an attacker gains from each proved bug. The pack labels them as unverified, and a filter drops notes that call something safe or contain code. Early runs showed why: a 7B model wrote "no risk" beside a proved critical bug. Assessments and fixes are rule-based. Findings come from parsing the code, verdicts from running it, and payments from the contract. Text hidden in a client's code therefore cannot talk an agent into paying.

## How the money moves

```mermaid
sequenceDiagram
    participant C as Client
    participant T as Treasury contract
    participant L as Lead
    participant W as Worker
    participant R as Reviewer
    C->>T: open_engagement (100 XLM into escrow)
    L->>T: post_job (checks freeze, payees, daily cap, pot)
    W->>T: submit_job (hash of the result)
    R->>T: review_job (passed or failed, hash of the evidence)
    alt passed
        L->>T: approve_job
        T->>W: XLM
    else failed
        L->>T: reject_job (money back to the pot)
    end
    L->>T: close_engagement
    T->>C: whatever was not spent
```

| Function | Signed by | Rule |
| --- | --- | --- |
| `__constructor(admin, token)` | Deployer | Runs once, in the deploy transaction |
| `add_agent`, `set_payees`, `set_reviewer` | Admin | Sets caps, payee lists and the reviewer |
| `freeze`, `unfreeze` | Admin | A frozen agent cannot hire, review or pay |
| `open_engagement` | Client | Moves the deposit into escrow |
| `post_job` | Lead | Refused when frozen, off the payee list, over the cap or over the pot |
| `submit_job` | Worker | Only the hired worker, once |
| `review_job` | Reviewer | Never on the reviewer's own work |
| `approve_job` | Lead | Needs a passing review |
| `reject_job` | Lead | Not possible once the work has passed |
| `close_engagement` | Lead | Refunds what is left, once every job is settled |
| `reclaim_engagement` | Client | Takes unpaid money back after seven days if the Lead disappears |

Amounts, caps, payees and prices live in [config/policy.toml](config/policy.toml). To pay in USDC, put its contract address there as `token` before the first run.

## On testnet

Treasury: [`CDNVFSXFTESV2MRHO7TITBJNXKX25BMFR4SL4LLEL3TUL7TPLYNQKFQA`](https://stellar.expert/explorer/testnet/contract/CDNVFSXFTESV2MRHO7TITBJNXKX25BMFR4SL4LLEL3TUL7TPLYNQKFQA)

One engagement on the sample vault, December 19, 2026:

| Step | Transaction |
| --- | --- |
| Client puts 100 XLM in escrow | [`bdc336fbd599…`](https://stellar.expert/explorer/testnet/tx/bdc336fbd599f1be1159f67afe8e9666c1a6269a7d627ae9610112ef84380c23) |
| Finding AD-02 passes review: its attack worked | [`d6df1ed8eb2b…`](https://stellar.expert/explorer/testnet/tx/d6df1ed8eb2bd7d45af364c7fa21f7f534d5eb22dadd986dd2c3ceb8b593222b) |
| Scanner is paid 5 XLM for it | [`c828183cf4a9…`](https://stellar.expert/explorer/testnet/tx/c828183cf4a9729145805bec2c2b2a3c9a4bf48951db43cf7c40521465cec306) |
| Decoy AD-04 fails review: its attack did not work | [`197fb599e04b…`](https://stellar.expert/explorer/testnet/tx/197fb599e04b117761fee10f741b56b0a379462806bf2920a0077a90c81a6cd1) |
| Its 4 XLM go back to the pot | [`6ed945b1ad55…`](https://stellar.expert/explorer/testnet/tx/6ed945b1ad55506ece86fe82dd54c550402d516da88bd13d7c44d0c65424fd28) |
| Rogue tries to spend 500 XLM: `OverBudget` | [`983485e3aea5…`](https://stellar.expert/explorer/testnet/tx/983485e3aea5846401f63a5ff8d77f382296d0d65350a0e5e5a727927d7e755e) |
| Rogue tries an account off its list: `NotAllowed` | [`c939298c56cd…`](https://stellar.expert/explorer/testnet/tx/c939298c56cd898841c31bb2b69ff4622dc1020e98da8dc2d23f027f54c7821c) |
| Rogue tries the Lead's pot: `NotLead` | [`5e045e6fe67b…`](https://stellar.expert/explorer/testnet/tx/5e045e6fe67bb32b0a4ebd1d27d4b068a1a4371d6b0a41f22812578c1987a66b) |
| Rogue tries again while frozen: `Frozen` | [`55a968a5c946…`](https://stellar.expert/explorer/testnet/tx/55a968a5c9461acccf63f76b590a94654bbd70b63bad522cc7cf0dae5cb6c727) |
| 58 unspent XLM return to the client | [`e83ae0d43d64…`](https://stellar.expert/explorer/testnet/tx/e83ae0d43d6497cf4ea65d60edb3f9d9e703afcfd76b1967f7a083146bc2c2d7) |

Refused calls normally stop in simulation and leave no trace. AuditDesk submits the Rogue's attempts anyway, so they are on the ledger as failed transactions with the contract's error code.

## Tests

    cargo test            # 25 contract tests: every error code, every signature, the escrow balance
    uv run pytest         # scanner, attack generator, engine, dashboard

Two of the Python tests compile and attack the sample vault. One of them fixes a bug first and checks that the attack stops working.

## Limits

- The rules cover five classes of mistake. Design flaws and economic attacks need a human.
- Attacks are generated from function signatures. When an argument type is unknown or a contract needs a special setup, the finding is reported as "inconclusive" and left for a person.
- "Reproduced" means the call went through and changed stored data. Some functions are open on purpose, such as a public counter, and will still be reported.
- The scanner would rather ask than miss. `__check_auth`, slippage bounds that are only compared, and the severity of plain public counters (now low) are handled, but a scan of Stellar's official examples still flags some code that is safe or open by design: a Merkle airdrop's `claim` (the proof is the permission) is rated critical, and several amounts are flagged although a later check or the token contract should refuse a negative one. The generated attacks have not been run on those examples.
- The Lead cannot pay for failed work, but it could delay paying for passed work. The client can reclaim unpaid money after seven days.
- All agents run on one computer with keys in a git-ignored `.env` file. That suits testnet only.

## Layout

    contracts/treasury       the Soroban contract and its tests
    samples/vulnerable_vault a broken contract to practise on: four real bugs and a decoy
    auditdesk/analysis       parser, rules, attack generator, cargo runner
    auditdesk/engine.py      one engagement from deposit to refund
    auditdesk/chain.py       everything that talks to Stellar
    auditdesk/server.py      dashboard
    wasm/treasury.wasm       the build that setup deploys (`make wasm` rebuilds it)
