#![no_std]
//! AuditDesk treasury: escrow, per-agent daily budgets, payee lists and
//! pay-after-review for a team of AI agents.
//!
//! Agents never hold the team's money. Every payment goes through this
//! contract, so the spending rules cannot be skipped by a misbehaving agent.

mod events;
mod types;

#[cfg(test)]
mod test;

pub use types::{Agent, DataKey, Engagement, Error, Job, JobStatus};

use events::{
    AgentAdded, AgentFrozen, EngagementClosed, EngagementOpened, JobPaid, JobPosted, JobRejected,
    JobReviewed, JobSubmitted,
};
use soroban_sdk::{
    contract, contractimpl, token, Address, BytesN, Env, IntoVal, Symbol, TryFromVal, Val, Vec,
};

const SECONDS_PER_DAY: u64 = 86_400;
/// After this long the client can take unspent money back without the Lead.
const RECLAIM_AFTER: u64 = 7 * SECONDS_PER_DAY;
const LEDGERS_PER_DAY: u32 = 17_280;
const TTL_THRESHOLD: u32 = 30 * LEDGERS_PER_DAY;
const TTL_EXTEND_TO: u32 = 60 * LEDGERS_PER_DAY;

#[contract]
pub struct Treasury;

#[contractimpl]
impl Treasury {
    /// Runs once, atomically with deployment, so nobody can front-run setup.
    pub fn __constructor(env: Env, admin: Address, token: Address) {
        let store = env.storage().instance();
        store.set(&DataKey::Admin, &admin);
        store.set(&DataKey::Token, &token);
    }

    // ---- Admin ----------------------------------------------------------

    /// Registers an agent, or updates the role and cap of an existing one
    /// without touching its spending, reputation or frozen flag.
    pub fn add_agent(env: Env, agent: Address, role: Symbol, daily_cap: i128) -> Result<(), Error> {
        require_admin(&env);
        if daily_cap < 0 {
            return Err(Error::BadAmount);
        }
        let key = DataKey::Agent(agent.clone());
        let mut record = load(&env, &key).unwrap_or(Agent {
            role: role.clone(),
            daily_cap,
            spent: 0,
            day: today(&env),
            frozen: false,
            jobs_done: 0,
        });
        record.role = role.clone();
        record.daily_cap = daily_cap;
        save(&env, &key, &record);
        AgentAdded {
            agent,
            role,
            daily_cap,
        }
        .publish(&env);
        Ok(())
    }

    /// Replaces the list of accounts `agent` may hire.
    pub fn set_payees(env: Env, agent: Address, payees: Vec<Address>) -> Result<(), Error> {
        require_admin(&env);
        load_agent(&env, &agent)?;
        save(&env, &DataKey::Payees(agent), &payees);
        Ok(())
    }

    /// Names the agent whose attestation every other worker's job needs.
    pub fn set_reviewer(env: Env, reviewer: Address) -> Result<(), Error> {
        require_admin(&env);
        load_agent(&env, &reviewer)?;
        env.storage().instance().set(&DataKey::Reviewer, &reviewer);
        Ok(())
    }

    /// Kill switch: a frozen agent can neither hire, review nor release money.
    pub fn freeze(env: Env, agent: Address) -> Result<(), Error> {
        set_frozen(&env, agent, true)
    }

    pub fn unfreeze(env: Env, agent: Address) -> Result<(), Error> {
        set_frozen(&env, agent, false)
    }

    // ---- Engagements ----------------------------------------------------

    /// Moves the client's payment into escrow as the Lead's pot.
    pub fn open_engagement(
        env: Env,
        client: Address,
        lead: Address,
        amount: i128,
        scope_hash: BytesN<32>,
    ) -> Result<u64, Error> {
        client.require_auth();
        if amount <= 0 {
            return Err(Error::BadAmount);
        }
        load_agent(&env, &lead)?;
        let eng_id = next_id(&env, &DataKey::NextEngagement);
        let eng = Engagement {
            client: client.clone(),
            lead: lead.clone(),
            deposit: amount,
            available: amount,
            reserved: 0,
            scope_hash: scope_hash.clone(),
            opened_at: env.ledger().timestamp(),
            closed: false,
        };
        save(&env, &DataKey::Engagement(eng_id), &eng);
        token_client(&env).transfer(&client, env.current_contract_address(), &amount);
        EngagementOpened {
            eng_id,
            client,
            lead,
            amount,
            scope_hash,
        }
        .publish(&env);
        Ok(eng_id)
    }

    /// Lead settles up: whatever was not spent goes back to the client.
    pub fn close_engagement(env: Env, eng_id: u64) -> Result<i128, Error> {
        let eng = load_engagement(&env, eng_id)?;
        eng.lead.require_auth();
        if eng.closed {
            return Err(Error::Closed);
        }
        if eng.reserved != 0 {
            return Err(Error::JobsPending);
        }
        Ok(refund_and_close(&env, eng_id, eng))
    }

    /// Client's way out when the Lead disappears: after seven days all money
    /// that has not been paid to a worker can be taken back.
    pub fn reclaim_engagement(env: Env, eng_id: u64) -> Result<i128, Error> {
        let eng = load_engagement(&env, eng_id)?;
        eng.client.require_auth();
        if eng.closed {
            return Err(Error::Closed);
        }
        if env.ledger().timestamp() < eng.opened_at + RECLAIM_AFTER {
            return Err(Error::TooEarly);
        }
        Ok(refund_and_close(&env, eng_id, eng))
    }

    // ---- Jobs -----------------------------------------------------------

    /// Hires `worker`. The money is reserved now and paid on `approve_job`.
    pub fn post_job(
        env: Env,
        eng_id: u64,
        client_agent: Address,
        worker: Address,
        amount: i128,
        spec_hash: BytesN<32>,
    ) -> Result<u64, Error> {
        client_agent.require_auth();
        if amount <= 0 {
            return Err(Error::BadAmount);
        }
        let mut agent = load_agent(&env, &client_agent)?;
        if agent.frozen {
            return Err(Error::Frozen);
        }
        let payees: Vec<Address> =
            load(&env, &DataKey::Payees(client_agent.clone())).unwrap_or(Vec::new(&env));
        if worker == client_agent || !payees.contains(&worker) {
            return Err(Error::NotAllowed);
        }
        load_agent(&env, &worker)?;

        let day = today(&env);
        if agent.day != day {
            agent.day = day;
            agent.spent = 0;
        }
        if amount > agent.daily_cap - agent.spent {
            return Err(Error::OverBudget);
        }

        let mut eng = load_engagement(&env, eng_id)?;
        if eng.closed {
            return Err(Error::Closed);
        }
        if eng.lead != client_agent {
            return Err(Error::NotLead);
        }
        if amount > eng.available {
            return Err(Error::PotEmpty);
        }

        agent.spent += amount;
        eng.available -= amount;
        eng.reserved += amount;
        let job_id = next_id(&env, &DataKey::NextJob);
        let job = Job {
            eng_id,
            client_agent: client_agent.clone(),
            worker: worker.clone(),
            amount,
            spec_hash: spec_hash.clone(),
            result_hash: None,
            evidence_hash: None,
            day,
            status: JobStatus::Open,
        };
        save(&env, &DataKey::Agent(client_agent.clone()), &agent);
        save(&env, &DataKey::Engagement(eng_id), &eng);
        save(&env, &DataKey::Job(job_id), &job);
        JobPosted {
            eng_id,
            job_id,
            client_agent,
            worker,
            amount,
            spec_hash,
        }
        .publish(&env);
        Ok(job_id)
    }

    /// Worker marks the job as delivered.
    pub fn submit_job(
        env: Env,
        job_id: u64,
        worker: Address,
        result_hash: BytesN<32>,
    ) -> Result<(), Error> {
        worker.require_auth();
        let mut job = load_job(&env, job_id)?;
        if job.worker != worker {
            return Err(Error::NotWorker);
        }
        if job.status != JobStatus::Open {
            return Err(Error::BadStatus);
        }
        job.result_hash = Some(result_hash.clone());
        job.status = JobStatus::Submitted;
        save(&env, &DataKey::Job(job_id), &job);
        JobSubmitted {
            eng_id: job.eng_id,
            job_id,
            result_hash,
        }
        .publish(&env);
        Ok(())
    }

    /// Reviewer attests whether the delivered work holds up, pinning the hash
    /// of the evidence (for a finding: its proof-of-concept test run).
    pub fn review_job(
        env: Env,
        job_id: u64,
        passed: bool,
        evidence_hash: BytesN<32>,
    ) -> Result<(), Error> {
        let reviewer = load_reviewer(&env)?;
        reviewer.require_auth();
        if load_agent(&env, &reviewer)?.frozen {
            return Err(Error::Frozen);
        }
        let mut job = load_job(&env, job_id)?;
        if job.worker == reviewer {
            return Err(Error::NotAllowed);
        }
        if job.status != JobStatus::Submitted {
            return Err(Error::BadStatus);
        }
        job.status = if passed {
            JobStatus::Passed
        } else {
            JobStatus::Failed
        };
        job.evidence_hash = Some(evidence_hash.clone());
        save(&env, &DataKey::Job(job_id), &job);
        JobReviewed {
            eng_id: job.eng_id,
            job_id,
            passed,
            evidence_hash,
        }
        .publish(&env);
        Ok(())
    }

    /// Hiring agent releases the money. Work by anyone but the reviewer must
    /// carry a passing review first.
    pub fn approve_job(env: Env, job_id: u64) -> Result<(), Error> {
        let mut job = load_job(&env, job_id)?;
        job.client_agent.require_auth();
        if load_agent(&env, &job.client_agent)?.frozen {
            return Err(Error::Frozen);
        }
        match job.status {
            JobStatus::Passed => {}
            JobStatus::Submitted if job.worker == load_reviewer(&env)? => {}
            JobStatus::Submitted => return Err(Error::NotReviewed),
            _ => return Err(Error::BadStatus),
        }
        let mut eng = load_engagement(&env, job.eng_id)?;
        if eng.closed {
            return Err(Error::Closed);
        }
        let mut worker = load_agent(&env, &job.worker)?;

        eng.reserved -= job.amount;
        worker.jobs_done += 1;
        job.status = JobStatus::Paid;
        save(&env, &DataKey::Engagement(job.eng_id), &eng);
        save(&env, &DataKey::Agent(job.worker.clone()), &worker);
        save(&env, &DataKey::Job(job_id), &job);
        token_client(&env).transfer(&env.current_contract_address(), &job.worker, &job.amount);
        JobPaid {
            eng_id: job.eng_id,
            job_id,
            worker: job.worker,
            amount: job.amount,
        }
        .publish(&env);
        Ok(())
    }

    /// Returns the reserved money to the pot and to today's budget. Work that
    /// passed review cannot be rejected, so a worker cannot be stiffed.
    pub fn reject_job(env: Env, job_id: u64) -> Result<(), Error> {
        let mut job = load_job(&env, job_id)?;
        job.client_agent.require_auth();
        match job.status {
            JobStatus::Open | JobStatus::Submitted | JobStatus::Failed => {}
            _ => return Err(Error::BadStatus),
        }
        let mut eng = load_engagement(&env, job.eng_id)?;
        if eng.closed {
            return Err(Error::Closed);
        }
        let mut agent = load_agent(&env, &job.client_agent)?;

        eng.reserved -= job.amount;
        eng.available += job.amount;
        if agent.day == job.day {
            agent.spent -= job.amount;
        }
        job.status = JobStatus::Refunded;
        save(&env, &DataKey::Engagement(job.eng_id), &eng);
        save(&env, &DataKey::Agent(job.client_agent.clone()), &agent);
        save(&env, &DataKey::Job(job_id), &job);
        JobRejected {
            eng_id: job.eng_id,
            job_id,
            amount: job.amount,
        }
        .publish(&env);
        Ok(())
    }

    // ---- Views ----------------------------------------------------------

    pub fn get_agent(env: Env, agent: Address) -> Result<Agent, Error> {
        load_agent(&env, &agent)
    }

    pub fn get_job(env: Env, job_id: u64) -> Result<Job, Error> {
        load_job(&env, job_id)
    }

    pub fn get_engagement(env: Env, eng_id: u64) -> Result<Engagement, Error> {
        load_engagement(&env, eng_id)
    }

    /// What `agent` may still reserve today.
    pub fn budget_left(env: Env, agent: Address) -> Result<i128, Error> {
        let a = load_agent(&env, &agent)?;
        let spent = if a.day == today(&env) { a.spent } else { 0 };
        Ok((a.daily_cap - spent).max(0))
    }
}

// ---- Helpers ------------------------------------------------------------

fn require_admin(env: &Env) {
    let admin: Address = env
        .storage()
        .instance()
        .get(&DataKey::Admin)
        .expect("set by the constructor");
    admin.require_auth();
    bump_instance(env);
}

fn load_reviewer(env: &Env) -> Result<Address, Error> {
    env.storage()
        .instance()
        .get(&DataKey::Reviewer)
        .ok_or(Error::NoReviewer)
}

fn token_client(env: &Env) -> token::TokenClient<'_> {
    let token: Address = env
        .storage()
        .instance()
        .get(&DataKey::Token)
        .expect("set by the constructor");
    token::TokenClient::new(env, &token)
}

fn today(env: &Env) -> u64 {
    env.ledger().timestamp() / SECONDS_PER_DAY
}

fn set_frozen(env: &Env, agent: Address, frozen: bool) -> Result<(), Error> {
    require_admin(env);
    let mut record = load_agent(env, &agent)?;
    record.frozen = frozen;
    save(env, &DataKey::Agent(agent.clone()), &record);
    AgentFrozen { agent, frozen }.publish(env);
    Ok(())
}

fn refund_and_close(env: &Env, eng_id: u64, mut eng: Engagement) -> i128 {
    let refund = eng.available + eng.reserved;
    eng.available = 0;
    eng.reserved = 0;
    eng.closed = true;
    save(env, &DataKey::Engagement(eng_id), &eng);
    if refund > 0 {
        token_client(env).transfer(&env.current_contract_address(), &eng.client, &refund);
    }
    EngagementClosed { eng_id, refund }.publish(env);
    refund
}

fn next_id(env: &Env, key: &DataKey) -> u64 {
    let store = env.storage().instance();
    let id: u64 = store.get(key).unwrap_or(1);
    store.set(key, &(id + 1));
    bump_instance(env);
    id
}

fn bump_instance(env: &Env) {
    env.storage()
        .instance()
        .extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
}

fn load<T: TryFromVal<Env, Val>>(env: &Env, key: &DataKey) -> Option<T> {
    env.storage().persistent().get(key)
}

fn save<T: IntoVal<Env, Val>>(env: &Env, key: &DataKey, value: &T) {
    let store = env.storage().persistent();
    store.set(key, value);
    store.extend_ttl(key, TTL_THRESHOLD, TTL_EXTEND_TO);
}

fn load_agent(env: &Env, agent: &Address) -> Result<Agent, Error> {
    load(env, &DataKey::Agent(agent.clone())).ok_or(Error::NotAgent)
}

fn load_job(env: &Env, job_id: u64) -> Result<Job, Error> {
    load(env, &DataKey::Job(job_id)).ok_or(Error::NoJob)
}

fn load_engagement(env: &Env, eng_id: u64) -> Result<Engagement, Error> {
    load(env, &DataKey::Engagement(eng_id)).ok_or(Error::NoEngagement)
}
