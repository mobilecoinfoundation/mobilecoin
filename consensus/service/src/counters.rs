// Copyright (c) 2018-2022 The MobileCoin Foundation

use mc_util_metrics::{
    register, register_histogram, Collector, Desc, Histogram, IntCounter, IntCounterVec, IntGauge,
    MetricFamily, OpMetrics, Opts,
};

lazy_static::lazy_static! {
    pub static ref OP_COUNTERS: OpMetrics = OpMetrics::new_and_registered("consensus_scp");
    pub static ref TX_VALIDATION_ERROR_COUNTER: TxValidationErrorMetrics = TxValidationErrorMetrics::new_and_registered();
    pub static ref PEER_AUTH_METRICS: PeerAuthMetrics = PeerAuthMetrics::new_and_registered();
    pub static ref PENDING_VALUE_PROCESSING_TIME: Histogram = register_histogram!(
        "pending_value_processing_time",
        "Time from receiving a value until it is externalized (in seconds)",
        vec![1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 15.0, 20.0, 25.0, 30.0, 45.0, 60.0]
    ).unwrap();
}

lazy_static::lazy_static! {
    // consensus_msgs_from_network queue size.
    pub static ref CONSENSUS_MSGS_FROM_NETWORK_QUEUE_SIZE: IntGauge = OP_COUNTERS.gauge("consensus_msgs_from_network_queue_size");

    // Messages rejected because a configured issuer claimed a different signing key.
    pub static ref CONSENSUS_MSG_ISSUER_KEY_MISMATCHES: IntCounter = OP_COUNTERS.counter("consensus_msg_issuer_key_mismatches");

    // Transactions externalized through byzantine ledger service since this node started.
    pub static ref TX_EXTERNALIZED_COUNT: IntCounter = OP_COUNTERS.counter("tx_externalized_count");

    // Number of pending values. NOTE: This gauge is also used to rate limit
    // add_transaction requests, in order that our metered_channel of pending values remains
    // under a set limit.
    pub static ref CUR_NUM_PENDING_VALUES: IntGauge = OP_COUNTERS.gauge("cur_num_pending_values");

    // Current slot number.
    pub static ref CUR_SLOT_NUM: IntGauge = OP_COUNTERS.gauge("cur_slot_num");

    // Current slot phase.
    pub static ref CUR_SLOT_PHASE: IntGauge = OP_COUNTERS.gauge("cur_slot_phase");

    // Current slot number of voted nominated values.
    pub static ref CUR_SLOT_NUM_VOTED_NOMINATED: IntGauge = OP_COUNTERS.gauge("cur_slot_num_voted_nominated");

    // Current slot number of accepted nominated valutes.
    pub static ref CUR_SLOT_NUM_ACCEPTED_NOMINATED: IntGauge = OP_COUNTERS.gauge("cur_slot_num_accepted_nominated");

    // Current slot number of confirmed nominated values.
    pub static ref CUR_SLOT_NUM_CONFIRMED_NOMINATED: IntGauge = OP_COUNTERS.gauge("cur_slot_num_confirmed_nominated");

    // Current slot nomination round.
    pub static ref CUR_SLOT_NOMINATION_ROUND: IntGauge = OP_COUNTERS.gauge("cur_slot_nomination_round");

    // Current slot ballot counter.
    pub static ref CUR_SLOT_BALLOT_COUNTER: IntGauge = OP_COUNTERS.gauge("cur_slot_ballot_counter");

    // Previous slot number.
    pub static ref PREV_SLOT_NUMBER: IntGauge = OP_COUNTERS.gauge("prev_slot_number");

    // Timestamp of when the last slot has ended.
    pub static ref PREV_SLOT_ENDED_AT: IntGauge = OP_COUNTERS.gauge("prev_slot_ended_at");

    // Number of values externalized in the previous slot.
    pub static ref PREV_SLOT_NUM_EXT_VALS: IntGauge = OP_COUNTERS.gauge("prev_slot_num_ext_vals");

    // Number of pending values when the previous slot ended.
    pub static ref PREV_NUM_PENDING_VALUES: IntGauge = OP_COUNTERS.gauge("prev_num_pending_values");

    // Previous slot number of voted nominated values.
    pub static ref PREV_SLOT_NUM_VOTED_NOMINATED: IntGauge = OP_COUNTERS.gauge("prev_slot_num_voted_nominated");

    // Previous slot number of accepted nominated valutes.
    pub static ref PREV_SLOT_NUM_ACCEPTED_NOMINATED: IntGauge = OP_COUNTERS.gauge("prev_slot_num_accepted_nominated");

    // Previous slot number of confirmed nominated values.
    pub static ref PREV_SLOT_NUM_CONFIRMED_NOMINATED: IntGauge = OP_COUNTERS.gauge("prev_slot_num_confirmed_nominated");

    // Previous slot nomination round.
    pub static ref PREV_SLOT_NOMINATION_ROUND: IntGauge = OP_COUNTERS.gauge("prev_slot_nomination_round");

    // ByzantineLedger message queue size.
    pub static ref BYZANTINE_LEDGER_MESSAGE_QUEUE_SIZE: IntGauge = OP_COUNTERS.gauge("byzantine_ledger_msg_queue_size");

    // Number of entries in the transactions cache.
    pub static ref TX_CACHE_NUM_ENTRIES: IntGauge = OP_COUNTERS.gauge("tx_cache_num_entries");

    // Number of consensus messages dropped due to referencing an invalid previous block id.
    pub static ref SCP_MESSAGES_DROPPED_DUE_TO_INVALID_PREV_BLOCK_ID: IntCounter = OP_COUNTERS.counter("scp_messages_dropped_due_to_invalid_prev_block_id");

    // Number of times catchup is initiated
    pub static ref CATCHUP_INITIATED: IntCounter = OP_COUNTERS.counter("catchup_initiated");

    // Number of times attestation is initiated
    pub static ref ATTESTATION_INITIATED: IntCounter = OP_COUNTERS.counter("attestation_initiated");

    // Number of times a transaction is added to the user_api_service
    pub static ref ADD_TX_INITIATED: IntCounter = OP_COUNTERS.counter("add_tx_initiated");

    // Number of times a transaction is added to the user_api_service
    pub static ref ADD_TX: IntCounter = OP_COUNTERS.counter("add_tx");

    // Time it takes to perform the well-formed check
    pub static ref WELL_FORMED_CHECK_TIME: Histogram = OP_COUNTERS.histogram("well_formed_check_time");

    // Time it takes to validate a transaction
    pub static ref VALIDATE_TX_TIME: Histogram = OP_COUNTERS.histogram("validate_tx_time");

    // Consensus enclave attestation evidence timestamp, represented as seconds of UTC time since Unix epoch 1970-01-01T00:00:00Z.
    pub static ref ENCLAVE_ATTESTATION_EVIDENCE_TIMESTAMP: IntGauge = OP_COUNTERS.gauge("enclave_attestation_evidence_timestamp");

    // Number of times a ProposeMintConfigTx call has been initiated.
    pub static ref PROPOSE_MINT_CONFIG_TX_INITIATED: IntCounter = OP_COUNTERS.counter("propose_mint_config_tx_initiated");

    // Number of times a ProposeMintConfigTx call has returned a response.
    pub static ref PROPOSE_MINT_CONFIG_TX: IntCounter = OP_COUNTERS.counter("propose_mint_config_tx");

    // Number of times a ProposeMintTx call has been initiated.
    pub static ref PROPOSE_MINT_TX_INITIATED: IntCounter = OP_COUNTERS.counter("propose_mint_tx_initiated");

    // Number of times a ProposeMintTx call has returned a response.
    pub static ref PROPOSE_MINT_TX: IntCounter = OP_COUNTERS.counter("propose_mint_tx");
}

/// TxValidationErrorMetrics keeps track of tx validation errors upon ingress
/// (with the add tx GRPC call). This cannot use the standard OpMetrics since we
/// want to have a separate counter per each error (OpMetrics uses an "op" label
/// to distinguish between different counters, this metric will have an "err"
/// label).
#[derive(Clone)]
pub struct TxValidationErrorMetrics {
    counters: IntCounterVec,
}

impl TxValidationErrorMetrics {
    pub fn new() -> Self {
        Self {
            counters: IntCounterVec::new(
                Opts::new(
                    "consensus_service_tx_validation_errors",
                    "Counters for consensus service transaction validation errors",
                ),
                &["err"],
            )
            .unwrap(),
        }
    }

    pub fn new_and_registered() -> Self {
        let metrics = Self::new();
        register(Box::new(metrics.clone()))
            .expect("TxValidationErrorMetrics registration on Prometheus failed.");

        metrics
    }

    pub fn inc(&self, err: &str) {
        self.counters.with_label_values(&[err]).inc();
    }
}

impl Collector for TxValidationErrorMetrics {
    fn desc(&self) -> Vec<&Desc> {
        self.counters.desc()
    }
    fn collect(&self) -> Vec<MetricFamily> {
        self.counters.collect()
    }
}

/// PeerAuthMetrics keeps track of how the peer authentication tokens sent with
/// calls to the peer port fared. This cannot use the standard OpMetrics since
/// failures are counted per reason and successes per peer.
#[derive(Clone)]
pub struct PeerAuthMetrics {
    /// Calls that came without a valid token, by reason.
    failures: IntCounterVec,

    /// Calls that came with a valid token, by the peer that sent it. Only
    /// configured peers can have a valid token, so the label is bounded.
    successes: IntCounterVec,
}

impl PeerAuthMetrics {
    pub fn new() -> Self {
        Self {
            failures: IntCounterVec::new(
                Opts::new(
                    "consensus_service_peer_auth_failures",
                    "Calls to the peer port without a valid peer authentication token",
                ),
                &["reason"],
            )
            .unwrap(),
            successes: IntCounterVec::new(
                Opts::new(
                    "consensus_service_peer_auth_successes",
                    "Calls to the peer port with a valid peer authentication token",
                ),
                &["peer"],
            )
            .unwrap(),
        }
    }

    // Nothing uses the peer authenticator yet, and it is the only user of this.
    #[allow(dead_code)]
    pub fn new_and_registered() -> Self {
        let metrics = Self::new();
        register(Box::new(metrics.clone()))
            .expect("PeerAuthMetrics registration on Prometheus failed.");

        metrics
    }

    pub fn inc_failure(&self, reason: &str) {
        self.failures.with_label_values(&[reason]).inc();
    }

    pub fn inc_success(&self, peer: &str) {
        self.successes.with_label_values(&[peer]).inc();
    }

    /// Start counting successes for a peer, at zero.
    pub fn track_peer(&self, peer: &str) {
        self.successes.with_label_values(&[peer]);
    }

    /// The number of failures counted for a reason.
    #[cfg(test)]
    pub fn failures(&self, reason: &str) -> u64 {
        self.failures.with_label_values(&[reason]).get()
    }

    /// The peers successes are counted for, sorted.
    #[cfg(test)]
    pub fn tracked_peers(&self) -> Vec<String> {
        let mut peers: Vec<String> = self
            .successes
            .collect()
            .iter()
            .flat_map(|family| family.get_metric())
            .map(|metric| metric.get_label()[0].value().to_string())
            .collect();
        peers.sort();
        peers
    }

    /// The number of successes counted for a peer.
    #[cfg(test)]
    pub fn successes(&self, peer: &str) -> u64 {
        self.successes.with_label_values(&[peer]).get()
    }
}

impl Collector for PeerAuthMetrics {
    fn desc(&self) -> Vec<&Desc> {
        [self.failures.desc(), self.successes.desc()].concat()
    }
    fn collect(&self) -> Vec<MetricFamily> {
        [self.failures.collect(), self.successes.collect()].concat()
    }
}
