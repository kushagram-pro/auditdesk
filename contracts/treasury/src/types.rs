use soroban_sdk::{contracterror, contracttype, Address, BytesN, Symbol};

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Admin,
    Token,
    Reviewer,
    NextJob,
    NextEngagement,
    Agent(Address),
    Payees(Address),
    Job(u64),
    Engagement(u64),
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Agent {
    pub role: Symbol,
    pub daily_cap: i128,
    /// Amount reserved or paid during `day`.
    pub spent: i128,
    /// Ledger day (unix time / 86 400) that `spent` refers to.
    pub day: u64,
    pub frozen: bool,
    /// Reputation: jobs delivered, reviewed and paid.
    pub jobs_done: u32,
}

#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JobStatus {
    Open,
    Submitted,
    /// The reviewer attested that the work holds up.
    Passed,
    /// The reviewer attested that it does not.
    Failed,
    Paid,
    Refunded,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Job {
    pub eng_id: u64,
    pub client_agent: Address,
    pub worker: Address,
    pub amount: i128,
    pub spec_hash: BytesN<32>,
    pub result_hash: Option<BytesN<32>>,
    pub evidence_hash: Option<BytesN<32>>,
    /// Ledger day the budget was charged, so a refund credits the right day.
    pub day: u64,
    pub status: JobStatus,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Engagement {
    pub client: Address,
    pub lead: Address,
    pub deposit: i128,
    /// Money neither reserved by a job nor paid out.
    pub available: i128,
    /// Money held for jobs that are not settled yet.
    pub reserved: i128,
    pub scope_hash: BytesN<32>,
    pub opened_at: u64,
    pub closed: bool,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    NotAgent = 1,
    Frozen = 2,
    OverBudget = 3,
    NotAllowed = 4,
    BadStatus = 5,
    BadAmount = 6,
    PotEmpty = 7,
    NotLead = 8,
    NotWorker = 9,
    NoEngagement = 10,
    NoJob = 11,
    Closed = 12,
    JobsPending = 13,
    TooEarly = 14,
    NoReviewer = 15,
    NotReviewed = 16,
}
