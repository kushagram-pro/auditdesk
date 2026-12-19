use soroban_sdk::{contractevent, Address, BytesN, Symbol};

#[contractevent]
pub struct AgentAdded {
    #[topic]
    pub agent: Address,
    pub role: Symbol,
    pub daily_cap: i128,
}

#[contractevent]
pub struct AgentFrozen {
    #[topic]
    pub agent: Address,
    pub frozen: bool,
}

#[contractevent]
pub struct EngagementOpened {
    #[topic]
    pub eng_id: u64,
    pub client: Address,
    pub lead: Address,
    pub amount: i128,
    pub scope_hash: BytesN<32>,
}

#[contractevent]
pub struct JobPosted {
    #[topic]
    pub eng_id: u64,
    #[topic]
    pub job_id: u64,
    pub client_agent: Address,
    pub worker: Address,
    pub amount: i128,
    pub spec_hash: BytesN<32>,
}

#[contractevent]
pub struct JobSubmitted {
    #[topic]
    pub eng_id: u64,
    #[topic]
    pub job_id: u64,
    pub result_hash: BytesN<32>,
}

#[contractevent]
pub struct JobReviewed {
    #[topic]
    pub eng_id: u64,
    #[topic]
    pub job_id: u64,
    pub passed: bool,
    pub evidence_hash: BytesN<32>,
}

#[contractevent]
pub struct JobPaid {
    #[topic]
    pub eng_id: u64,
    #[topic]
    pub job_id: u64,
    pub worker: Address,
    pub amount: i128,
}

#[contractevent]
pub struct JobRejected {
    #[topic]
    pub eng_id: u64,
    #[topic]
    pub job_id: u64,
    pub amount: i128,
}

#[contractevent]
pub struct EngagementClosed {
    #[topic]
    pub eng_id: u64,
    pub refund: i128,
}
