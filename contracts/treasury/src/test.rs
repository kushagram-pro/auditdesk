use super::*;
use soroban_sdk::{
    symbol_short,
    testutils::{Address as _, EnvTestConfig, Events as _, Ledger as _, MockAuth, MockAuthInvoke},
    token::{StellarAssetClient, TokenClient},
    vec,
};

const XLM: i128 = 10_000_000;

struct World {
    env: Env,
    id: Address,
    token: Address,
    client: Address,
    lead: Address,
    scanner: Address,
    reviewer: Address,
}

fn new_env() -> Env {
    let env = Env::new_with_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    });
    env.mock_all_auths();
    env.ledger().set_timestamp(1_766_000_000);
    env
}

impl World {
    fn new() -> Self {
        let env = new_env();
        let admin = Address::generate(&env);
        let token = env
            .register_stellar_asset_contract_v2(admin.clone())
            .address();
        let id = env.register(Treasury, (admin, token.clone()));
        let w = World {
            client: Address::generate(&env),
            lead: Address::generate(&env),
            scanner: Address::generate(&env),
            reviewer: Address::generate(&env),
            env,
            id,
            token,
        };
        StellarAssetClient::new(&w.env, &w.token).mint(&w.client, &(1_000 * XLM));
        let t = w.t();
        t.add_agent(&w.lead, &symbol_short!("lead"), &(50 * XLM));
        t.add_agent(&w.scanner, &symbol_short!("scanner"), &0);
        t.add_agent(&w.reviewer, &symbol_short!("reviewer"), &0);
        t.set_reviewer(&w.reviewer);
        let payees = vec![&w.env, w.scanner.clone(), w.reviewer.clone()];
        t.set_payees(&w.lead, &payees);
        w
    }

    fn t(&self) -> TreasuryClient<'_> {
        TreasuryClient::new(&self.env, &self.id)
    }

    fn hash(&self, b: u8) -> BytesN<32> {
        BytesN::from_array(&self.env, &[b; 32])
    }

    fn open(&self, xlm: i128) -> u64 {
        self.t()
            .open_engagement(&self.client, &self.lead, &(xlm * XLM), &self.hash(1))
    }

    fn post(&self, eng: u64, xlm: i128) -> u64 {
        let amount = xlm * XLM;
        self.t()
            .post_job(&eng, &self.lead, &self.scanner, &amount, &self.hash(2))
    }

    fn refusal(&self, eng: u64, from: &Address, to: &Address, stroops: i128) -> Error {
        self.t()
            .try_post_job(&eng, from, to, &stroops, &self.hash(2))
            .unwrap_err()
            .unwrap()
    }

    fn deliver(&self, job: u64, passed: bool) {
        self.t().submit_job(&job, &self.scanner, &self.hash(3));
        self.t().review_job(&job, &passed, &self.hash(4));
    }

    fn balance(&self, who: &Address) -> i128 {
        TokenClient::new(&self.env, &self.token).balance(who)
    }
}

#[test]
fn reviewed_job_pays_worker_and_refunds_client() {
    let w = World::new();
    let eng = w.open(100);
    assert_eq!(w.balance(&w.id), 100 * XLM);
    let job = w.post(eng, 10);
    assert_eq!(w.t().budget_left(&w.lead), 40 * XLM);
    w.deliver(job, true);
    w.t().approve_job(&job);

    assert_eq!(w.balance(&w.scanner), 10 * XLM);
    assert_eq!(w.t().get_agent(&w.scanner).jobs_done, 1);
    assert_eq!(w.t().get_job(&job).status, JobStatus::Paid);
    assert_eq!(w.t().get_job(&job).evidence_hash, Some(w.hash(4)));
    assert_eq!(w.t().close_engagement(&eng), 90 * XLM);
    assert_eq!(w.balance(&w.client), 990 * XLM);
    assert_eq!(w.balance(&w.id), 0);
}

#[test]
fn rejected_job_returns_money_to_pot_and_budget() {
    let w = World::new();
    let eng = w.open(100);
    let job = w.post(eng, 10);
    w.deliver(job, false);
    w.t().reject_job(&job);
    assert_eq!(w.t().budget_left(&w.lead), 50 * XLM);
    assert_eq!(w.t().get_engagement(&eng).available, 100 * XLM);
    assert_eq!(w.t().get_agent(&w.scanner).jobs_done, 0);
    assert_eq!(w.t().try_reject_job(&job), Err(Ok(Error::BadStatus)));
}

#[test]
fn daily_cap_is_enforced_and_resets_next_day() {
    let w = World::new();
    let eng = w.open(200);
    w.post(eng, 50);
    assert_eq!(w.refusal(eng, &w.lead, &w.scanner, 1), Error::OverBudget);
    w.env.ledger().with_mut(|l| l.timestamp += SECONDS_PER_DAY);
    w.post(eng, 50);
}

#[test]
fn refund_does_not_credit_a_later_day() {
    let w = World::new();
    let eng = w.open(200);
    let old = w.post(eng, 20);
    w.env.ledger().with_mut(|l| l.timestamp += SECONDS_PER_DAY);
    w.post(eng, 10);
    w.t().reject_job(&old);
    assert_eq!(w.t().budget_left(&w.lead), 40 * XLM);
}

#[test]
fn huge_amount_is_refused_not_overflowed() {
    let w = World::new();
    let eng = w.open(10);
    let err = w.refusal(eng, &w.lead, &w.scanner, i128::MAX);
    assert_eq!(err, Error::OverBudget);
}

#[test]
fn bad_amounts_are_refused() {
    let w = World::new();
    let eng = w.open(10);
    for amount in [0, -1, i128::MIN] {
        let err = w.refusal(eng, &w.lead, &w.scanner, amount);
        assert_eq!(err, Error::BadAmount);
        let opened = w
            .t()
            .try_open_engagement(&w.client, &w.lead, &amount, &w.hash(1));
        assert_eq!(opened, Err(Ok(Error::BadAmount)));
    }
    let added = w.t().try_add_agent(&w.lead, &symbol_short!("lead"), &-1);
    assert_eq!(added, Err(Ok(Error::BadAmount)));
}

#[test]
fn payee_list_is_enforced() {
    let w = World::new();
    let eng = w.open(10);
    let stranger = Address::generate(&w.env);
    assert_eq!(w.refusal(eng, &w.lead, &stranger, XLM), Error::NotAllowed);
    // Hiring yourself is refused even when you are on your own list.
    w.t().set_payees(&w.lead, &vec![&w.env, w.lead.clone()]);
    assert_eq!(w.refusal(eng, &w.lead, &w.lead, XLM), Error::NotAllowed);
}

#[test]
fn unknown_agents_are_refused() {
    let w = World::new();
    let eng = w.open(10);
    let stranger = Address::generate(&w.env);
    assert_eq!(w.refusal(eng, &stranger, &w.scanner, XLM), Error::NotAgent);
    w.t().set_payees(&w.lead, &vec![&w.env, stranger.clone()]);
    assert_eq!(w.refusal(eng, &w.lead, &stranger, XLM), Error::NotAgent);
    assert_eq!(w.t().try_freeze(&stranger), Err(Ok(Error::NotAgent)));
}

#[test]
fn only_the_engagement_lead_can_spend_its_pot() {
    let w = World::new();
    let eng = w.open(10);
    let rogue = Address::generate(&w.env);
    w.t().add_agent(&rogue, &symbol_short!("rogue"), &(5 * XLM));
    w.t().set_payees(&rogue, &vec![&w.env, w.scanner.clone()]);
    assert_eq!(w.refusal(eng, &rogue, &w.scanner, XLM), Error::NotLead);
}

#[test]
fn pot_cannot_be_overdrawn() {
    let w = World::new();
    let eng = w.open(10);
    w.post(eng, 8);
    let err = w.refusal(eng, &w.lead, &w.scanner, 3 * XLM);
    assert_eq!(err, Error::PotEmpty);
}

#[test]
fn frozen_lead_can_neither_hire_nor_pay() {
    let w = World::new();
    let eng = w.open(20);
    let job = w.post(eng, 5);
    w.deliver(job, true);
    w.t().freeze(&w.lead);
    assert_eq!(w.refusal(eng, &w.lead, &w.scanner, XLM), Error::Frozen);
    assert_eq!(w.t().try_approve_job(&job), Err(Ok(Error::Frozen)));
    w.t().unfreeze(&w.lead);
    w.t().approve_job(&job);
}

#[test]
fn frozen_reviewer_cannot_attest() {
    let w = World::new();
    let eng = w.open(20);
    let job = w.post(eng, 5);
    w.t().submit_job(&job, &w.scanner, &w.hash(3));
    w.t().freeze(&w.reviewer);
    let reviewed = w.t().try_review_job(&job, &true, &w.hash(4));
    assert_eq!(reviewed, Err(Ok(Error::Frozen)));
}

#[test]
fn unreviewed_or_failed_work_is_never_paid() {
    let w = World::new();
    let eng = w.open(20);
    let job = w.post(eng, 5);
    assert_eq!(w.t().try_approve_job(&job), Err(Ok(Error::BadStatus)));
    w.t().submit_job(&job, &w.scanner, &w.hash(3));
    assert_eq!(w.t().try_approve_job(&job), Err(Ok(Error::NotReviewed)));
    w.t().review_job(&job, &false, &w.hash(4));
    assert_eq!(w.t().try_approve_job(&job), Err(Ok(Error::BadStatus)));
    assert_eq!(w.balance(&w.scanner), 0);
}

#[test]
fn passed_work_cannot_be_rejected_or_paid_twice() {
    let w = World::new();
    let eng = w.open(20);
    let job = w.post(eng, 5);
    w.deliver(job, true);
    assert_eq!(w.t().try_reject_job(&job), Err(Ok(Error::BadStatus)));
    w.t().approve_job(&job);
    assert_eq!(w.t().try_approve_job(&job), Err(Ok(Error::BadStatus)));
    assert_eq!(w.balance(&w.scanner), 5 * XLM);
}

#[test]
fn reviewer_is_paid_by_the_lead_but_cannot_attest_own_work() {
    let w = World::new();
    let eng = w.open(20);
    let job = w.t().post_job(&eng, &w.lead, &w.reviewer, &XLM, &w.hash(2));
    w.t().submit_job(&job, &w.reviewer, &w.hash(3));
    let own = w.t().try_review_job(&job, &true, &w.hash(4));
    assert_eq!(own, Err(Ok(Error::NotAllowed)));
    w.t().approve_job(&job);
    assert_eq!(w.balance(&w.reviewer), XLM);
}

#[test]
fn only_the_hired_worker_can_submit_once() {
    let w = World::new();
    let eng = w.open(20);
    let job = w.post(eng, 5);
    let other = w.t().try_submit_job(&job, &w.reviewer, &w.hash(3));
    assert_eq!(other, Err(Ok(Error::NotWorker)));
    w.t().submit_job(&job, &w.scanner, &w.hash(3));
    let twice = w.t().try_submit_job(&job, &w.scanner, &w.hash(3));
    assert_eq!(twice, Err(Ok(Error::BadStatus)));
}

#[test]
fn close_waits_for_jobs_and_is_final() {
    let w = World::new();
    let eng = w.open(20);
    let job = w.post(eng, 5);
    let early = w.t().try_close_engagement(&eng);
    assert_eq!(early, Err(Ok(Error::JobsPending)));
    w.t().reject_job(&job);
    w.t().close_engagement(&eng);
    assert_eq!(w.t().try_close_engagement(&eng), Err(Ok(Error::Closed)));
    assert_eq!(w.refusal(eng, &w.lead, &w.scanner, XLM), Error::Closed);
}

#[test]
fn client_can_reclaim_after_a_week_and_jobs_are_void() {
    let w = World::new();
    let eng = w.open(20);
    let job = w.post(eng, 5);
    w.deliver(job, true);
    let early = w.t().try_reclaim_engagement(&eng);
    assert_eq!(early, Err(Ok(Error::TooEarly)));
    w.env.ledger().with_mut(|l| l.timestamp += RECLAIM_AFTER);
    assert_eq!(w.t().reclaim_engagement(&eng), 20 * XLM);
    assert_eq!(w.balance(&w.client), 1_000 * XLM);
    assert_eq!(w.t().try_approve_job(&job), Err(Ok(Error::Closed)));
    assert_eq!(w.t().try_reclaim_engagement(&eng), Err(Ok(Error::Closed)));
}

#[test]
fn missing_records_have_their_own_errors() {
    let w = World::new();
    assert_eq!(w.t().try_get_job(&9), Err(Ok(Error::NoJob)));
    assert_eq!(w.t().try_get_engagement(&9), Err(Ok(Error::NoEngagement)));
}

#[test]
fn review_needs_a_configured_reviewer() {
    let env = new_env();
    let a = Address::generate(&env);
    let t = TreasuryClient::new(&env, &env.register(Treasury, (a.clone(), a)));
    let reviewed = t.try_review_job(&1, &true, &BytesN::from_array(&env, &[0; 32]));
    assert_eq!(reviewed, Err(Ok(Error::NoReviewer)));
}

#[test]
fn updating_an_agent_keeps_spending_and_freeze() {
    let w = World::new();
    let eng = w.open(100);
    w.post(eng, 20);
    w.t().freeze(&w.lead);
    w.t()
        .add_agent(&w.lead, &symbol_short!("lead"), &(30 * XLM));
    let a = w.t().get_agent(&w.lead);
    assert_eq!((a.spent, a.frozen), (20 * XLM, true));
    assert_eq!(w.t().budget_left(&w.lead), 10 * XLM);
}

#[test]
fn every_state_change_needs_a_signature() {
    let w = World::new();
    let eng = w.open(20);
    let job = w.post(eng, 5);
    let (t, h, lead, worker) = (w.t(), w.hash(1), &w.lead, &w.scanner);
    w.env.set_auths(&[]);
    assert!(t.try_add_agent(lead, &symbol_short!("x"), &XLM).is_err());
    assert!(t.try_set_payees(lead, &vec![&w.env]).is_err());
    assert!(t.try_set_reviewer(lead).is_err());
    assert!(t.try_freeze(lead).is_err());
    assert!(t.try_unfreeze(lead).is_err());
    assert!(t.try_open_engagement(&w.client, lead, &XLM, &h).is_err());
    assert!(t.try_post_job(&eng, lead, worker, &XLM, &h).is_err());
    assert!(t.try_submit_job(&job, worker, &h).is_err());
    assert!(t.try_review_job(&job, &true, &h).is_err());
    assert!(t.try_approve_job(&job).is_err());
    assert!(t.try_reject_job(&job).is_err());
    assert!(t.try_close_engagement(&eng).is_err());
    assert!(t.try_reclaim_engagement(&eng).is_err());
}

#[test]
fn a_worker_signature_cannot_release_payment() {
    let w = World::new();
    let eng = w.open(20);
    let job = w.post(eng, 5);
    w.deliver(job, true);
    let sign_as = |who: &Address| {
        w.env.mock_auths(&[MockAuth {
            address: who,
            invoke: &MockAuthInvoke {
                contract: &w.id,
                fn_name: "approve_job",
                args: (job,).into_val(&w.env),
                sub_invokes: &[],
            },
        }]);
    };
    sign_as(&w.scanner);
    assert!(w.t().try_approve_job(&job).is_err());
    sign_as(&w.lead);
    assert!(w.t().try_approve_job(&job).is_ok());
}

#[test]
fn escrow_always_equals_open_engagements() {
    let w = World::new();
    let (a, b) = (w.open(30), w.open(40));
    let (j1, j2, j3) = (w.post(a, 7), w.post(b, 9), w.post(b, 4));
    w.deliver(j1, true);
    w.t().approve_job(&j1);
    w.deliver(j2, false);
    w.t().reject_job(&j2);
    w.t().reject_job(&j3);
    let pots = [a, b].map(|id| w.t().get_engagement(&id));
    let held: i128 = pots.iter().map(|e| e.available + e.reserved).sum();
    assert_eq!(w.balance(&w.id), held);
    assert_eq!(held, 63 * XLM);
}

#[test]
fn actions_emit_events() {
    let w = World::new();
    let eng = w.open(10);
    w.post(eng, 1);
    let from_treasury = w.env.events().all().filter_by_contract(&w.id);
    assert_eq!(from_treasury.events().len(), 1);
}
