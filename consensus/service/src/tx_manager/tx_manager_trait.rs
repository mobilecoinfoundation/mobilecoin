// Copyright (c) 2018-2022 The MobileCoin Foundation

use crate::tx_manager::TxManagerResult;
use mc_attest_enclave_api::{EnclaveMessage, PeerSession};
use mc_common::HashSet;
use mc_consensus_enclave::{TxContext, WellFormedEncryptedTx};
use mc_consensus_scp::SlotIndex;
use mc_transaction_core::tx::{TxHash, TxOutMembershipProof};

#[cfg(test)]
use mockall::*;

#[cfg_attr(test, automock)]
pub trait TxManager: Send {
    /// Insert a transaction into the cache. The transaction must be
    /// well-formed.
    ///
    /// This is for transactions that consensus refers to, which are needed
    /// whether or not the local ledger considers them valid. Transactions
    /// proposed by clients or peers go through `insert_proposed`.
    fn insert(&self, tx_context: TxContext) -> TxManagerResult<TxHash>;

    /// Insert a transaction that was proposed to this node into the cache.
    /// The transaction must be well-formed, and valid w.r.t. the current
    /// ledger. A transaction that is not valid is not cached.
    ///
    /// If the transaction is already cached, it stays cached, and the result
    /// says whether it is still valid.
    fn insert_proposed(&self, tx_context: TxContext) -> TxManagerResult<TxHash>;

    /// Remove expired transactions from the cache and return their hashes.
    ///
    /// This is meant to be called when a slot ends. A transaction is active in
    /// a call if the call lists it in `active`, or if it was added to the
    /// cache or proposed again (see `insert_proposed`) since the previous
    /// call. A call removes a transaction if either of these holds:
    /// * Its tombstone block is at or before `slot_index - retention`.
    /// * It has been inactive for `retention` slots: it is not active in this
    ///   call, and the last call in which it was active had a slot index at or
    ///   before `slot_index - retention`.
    ///
    /// # Arguments
    /// * `slot_index` - Index of the current slot.
    /// * `retention` - Number of slots that an expired transaction is kept for.
    /// * `active` - Hashes of transactions to count as active in this call, in
    ///   addition to the ones added or proposed again since the previous call.
    ///   Listing a transaction does not keep it past its tombstone block.
    fn remove_expired(
        &self,
        slot_index: SlotIndex,
        retention: u64,
        active: &[TxHash],
    ) -> HashSet<TxHash>;

    /// Returns true if the cache contains the corresponding transaction.
    fn contains(&self, tx_hash: &TxHash) -> bool;

    /// Number of cached entries.
    fn num_entries(&self) -> usize;

    /// Validate the transaction corresponding to the given hash against the
    /// current ledger.
    fn validate(&self, tx_hash: &TxHash) -> TxManagerResult<()>;

    /// Combines the transactions that correspond to the given hashes.
    fn combine(&self, tx_hashes: &[TxHash]) -> TxManagerResult<Vec<TxHash>>;

    /// Get an array of well-formed encrypted transactions and membership proofs
    /// that correspond to the provided tx hashes.
    ///
    /// # Arguments
    /// * `tx_hashes` - Hashes of well-formed transactions that are valid w.r.t.
    ///   the current ledger.
    fn tx_hashes_to_well_formed_encrypted_txs_and_proofs(
        &self,
        value: &[TxHash],
    ) -> TxManagerResult<Vec<(WellFormedEncryptedTx, Vec<TxOutMembershipProof>)>>;

    /// Creates a message containing a set of transactions that are encrypted
    /// for a peer.
    ///
    /// # Arguments
    /// * `tx_hashes` - transaction hashes.
    /// * `aad` - Additional authenticated data.
    /// * `peer` - Recipient of the encrypted message.
    fn encrypt_for_peer(
        &self,
        tx_hashes: &[TxHash],
        aad: &[u8],
        peer: &PeerSession,
    ) -> TxManagerResult<EnclaveMessage<PeerSession>>;

    /// Get the encrypted transaction corresponding to the given hash.
    fn get_encrypted_tx(&self, tx_hash: &TxHash) -> Option<WellFormedEncryptedTx>;
}
