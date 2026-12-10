// Copyright (c) 2018-2022 The MobileCoin Foundation

//! TxManager maps operations on transaction hashes to in-enclave operations on
//! the corresponding transactions.
//!
//! Internally, TxManager maintains a collection of (encrypted) transactions
//! that have been found to be well-formed. These can be thought of as the
//! "working set" of transactions that the consensus service may operate on.

#![allow(clippy::result_large_err)]
use crate::counters;
use mc_attest_enclave_api::{EnclaveMessage, PeerSession};
use mc_common::{
    logger::{log, Logger},
    HashMap, HashSet,
};
use mc_consensus_enclave::{
    ConsensusEnclave, TxContext, WellFormedEncryptedTx, WellFormedTxContext,
};
use mc_consensus_scp::SlotIndex;
use mc_transaction_core::{
    constants::MAX_TRANSACTIONS_PER_BLOCK,
    tx::{TxHash, TxOutMembershipProof},
};
use std::sync::{Arc, Mutex, MutexGuard};

mod error;
mod tx_manager_trait;
mod untrusted_interfaces;

pub use error::{TxManagerError, TxManagerResult};
pub use tx_manager_trait::TxManager;
pub use untrusted_interfaces::UntrustedInterfaces;

#[cfg(test)]
pub use tx_manager_trait::MockTxManager;

/// When a cached transaction was last active. See `TxManager::remove_expired`.
enum LastActive {
    /// Since the last `remove_expired` call: the transaction is new, or was
    /// proposed again.
    SinceLastCall,

    /// In the `remove_expired` call that had this slot index, and not since.
    AtSlot(SlotIndex),
}

struct CacheEntry {
    /// An encrypted transaction that has been found to be well-formed.
    encrypted_tx: WellFormedEncryptedTx,

    /// Context exposed by the enclave about this transaction.
    context: Arc<WellFormedTxContext>,

    /// When this transaction was last active.
    last_active: LastActive,
}

impl CacheEntry {
    pub fn encrypted_tx(&self) -> &WellFormedEncryptedTx {
        &self.encrypted_tx
    }

    pub fn context(&self) -> &Arc<WellFormedTxContext> {
        &self.context
    }
}

#[derive(Clone)]
pub struct TxManagerImpl<E: ConsensusEnclave + Send, UI: UntrustedInterfaces + Send> {
    /// Enclave.
    enclave: E,

    /// Application-specific custom interfaces for the untrusted part of
    /// validation/combining of values.
    untrusted: UI,

    /// Well-formed transactions, keyed by hash.
    cache: Arc<Mutex<HashMap<TxHash, CacheEntry>>>,

    /// Logger.
    logger: Logger,
}

impl<E: ConsensusEnclave + Send, UI: UntrustedInterfaces + Send> TxManagerImpl<E, UI> {
    /// Construct a new TxManager instance.
    pub fn new(enclave: E, untrusted: UI, logger: Logger) -> Self {
        Self {
            enclave,
            untrusted,
            logger,
            cache: Arc::new(Mutex::new(HashMap::default())),
        }
    }

    /// Performs the untrusted and enclave parts of the well-formed checks.
    /// If the transaction is well-formed, returns a new CacheEntry that may be
    /// added to the cache.
    fn is_well_formed(&self, tx_context: TxContext) -> TxManagerResult<CacheEntry> {
        let _metrics_timer = counters::WELL_FORMED_CHECK_TIME.start_timer();

        // The untrusted part of the well-formed check.
        let (current_block_index, highest_index_proofs) =
            self.untrusted.well_formed_check(&tx_context)?;

        // The enclave part of the well-formed check.
        let (well_formed_encrypted_tx, well_formed_tx_context) = self.enclave.tx_is_well_formed(
            tx_context.locally_encrypted_tx,
            current_block_index,
            highest_index_proofs,
        )?;

        Ok(CacheEntry {
            encrypted_tx: well_formed_encrypted_tx,
            context: Arc::new(well_formed_tx_context),
            last_active: LastActive::SinceLastCall,
        })
    }

    /// Performs the untrusted validity check against the current ledger.
    fn is_valid(&self, context: Arc<WellFormedTxContext>) -> TxManagerResult<()> {
        let _timer = counters::VALIDATE_TX_TIME.start_timer();
        self.untrusted.is_valid(context)?;
        Ok(())
    }

    fn lock_cache(&self) -> MutexGuard<'_, HashMap<TxHash, CacheEntry>> {
        self.cache.lock().expect("Lock poisoned")
    }

    /// The context of the cached transaction with the given hash, if any.
    fn cached_context(&self, tx_hash: &TxHash) -> Option<Arc<WellFormedTxContext>> {
        self.lock_cache()
            .get(tx_hash)
            .map(|entry| entry.context.clone())
    }

    /// Marks the cached transaction with the given hash as active. Returns
    /// false if the transaction is not in the cache.
    fn mark_active(&self, tx_hash: &TxHash) -> bool {
        match self.lock_cache().get_mut(tx_hash) {
            Some(entry) => {
                entry.last_active = LastActive::SinceLastCall;
                true
            }
            None => false,
        }
    }

    /// Adds a well-formed transaction to the cache.
    fn store(&self, tx_hash: TxHash, entry: CacheEntry) {
        {
            let mut cache = self.lock_cache();
            cache.insert(tx_hash, entry);
            counters::TX_CACHE_NUM_ENTRIES.set(cache.len() as i64);
        }

        log::trace!(
            self.logger,
            "Cached well-formed transaction {hash}",
            hash = tx_hash.to_string(),
        );
    }

    /// A utility method for resolving a list of TxHashes into CacheEntries that
    /// errors if any hashes are missing.
    fn get_cache_entries<'a, 'b, I>(
        cache: &'a MutexGuard<HashMap<TxHash, CacheEntry>>,
        tx_hashes: I,
    ) -> Result<Vec<&'a CacheEntry>, TxManagerError>
    where
        I: Iterator<Item = &'b TxHash>,
    {
        // Split `tx_hashes` into a list of found hashes and missing ones. This allows
        // us to return an error with the entire list of missing hashes.
        let (entries, not_found) = tx_hashes
            .map(|tx_hash| {
                cache
                    .get(tx_hash)
                    .map_or_else(|| (*tx_hash, None), |entry| (*tx_hash, Some(entry)))
            })
            .partition::<Vec<_>, _>(|(_tx_hash, result)| result.is_some());

        // If we are missing any hashes, return error.
        if !not_found.is_empty() {
            let not_found_tx_hashes = not_found.into_iter().map(|(tx_hash, _)| tx_hash).collect();
            return Err(TxManagerError::NotInCache(not_found_tx_hashes));
        }

        // Otherwise, return the found entries.
        Ok(entries
            .into_iter()
            .map(|(_tx_hash, entry)| entry.unwrap())
            .collect())
    }
}

impl<E: ConsensusEnclave + Send, UI: UntrustedInterfaces + Send> TxManager
    for TxManagerImpl<E, UI>
{
    /// Insert a transaction into the cache. The transaction must be
    /// well-formed.
    fn insert(&self, tx_context: TxContext) -> TxManagerResult<TxHash> {
        let tx_hash = tx_context.tx_hash;

        if self.cached_context(&tx_hash).is_some() {
            // The transaction is well-formed and is in the cache.
            return Ok(tx_hash);
        }

        let new_entry = self.is_well_formed(tx_context)?;
        self.store(tx_hash, new_entry);

        Ok(tx_hash)
    }

    /// Insert a transaction that was proposed to this node into the cache.
    /// The transaction must be well-formed, and valid w.r.t. the current
    /// ledger.
    fn insert_proposed(&self, tx_context: TxContext) -> TxManagerResult<TxHash> {
        let tx_hash = tx_context.tx_hash;

        if let Some(context) = self.cached_context(&tx_hash) {
            // The transaction is well-formed and is in the cache. It is only
            // of use to the proposer if it is still valid.
            //
            // The validity check reads the ledger, so it runs while the cache
            // is not locked: other threads, the worker among them, must not
            // wait for it. The cache can therefore change while it runs.
            self.is_valid(context)?;

            // The proposer goes on to submit the transaction to consensus, so
            // it is active, and must not be removed as idle before that.
            if self.mark_active(&tx_hash) {
                return Ok(tx_hash);
            }

            // The transaction was removed from the cache while it was being
            // validated. Add it again, as a new transaction.
        }

        let new_entry = self.is_well_formed(tx_context)?;

        // Anyone can propose a transaction. A transaction that is not valid
        // can never be added to a block, so it is not cached: a proposer would
        // otherwise fill the cache for free, for example with transactions
        // that spend an already spent input.
        self.is_valid(new_entry.context.clone())?;

        self.store(tx_hash, new_entry);

        Ok(tx_hash)
    }

    /// Remove expired transactions from the cache and return their hashes.
    ///
    /// # Arguments
    /// * `slot_index` - Index of the current slot.
    /// * `retention` - Number of slots that an expired transaction is kept for.
    /// * `active` - Hashes of the transactions that are active.
    fn remove_expired(
        &self,
        slot_index: SlotIndex,
        retention: u64,
        active: &[TxHash],
    ) -> HashSet<TxHash> {
        let expired_index = slot_index.saturating_sub(retention);
        let mut expired = HashSet::<TxHash>::default();

        let mut cache = self.lock_cache();

        for tx_hash in active {
            if let Some(entry) = cache.get_mut(tx_hash) {
                entry.last_active = LastActive::SinceLastCall;
            }
        }

        // find the expired entries and remove them, storing their keys in expired,
        // without destroying or re-allocating the cache
        cache.retain(|key, entry| -> bool {
            let is_idle = match entry.last_active {
                // The transaction is active in this call, so it is not idle,
                // whatever the retention is. Record this call for it.
                LastActive::SinceLastCall => {
                    entry.last_active = LastActive::AtSlot(slot_index);
                    false
                }
                LastActive::AtSlot(last_active) => last_active <= expired_index,
            };

            if entry.context().tombstone_block() <= expired_index || is_idle {
                expired.insert(*key);
                false
            } else {
                true
            }
        });

        counters::TX_CACHE_NUM_ENTRIES.set(cache.len() as i64);

        log::debug!(
            self.logger,
            "Removed {} expired transactions, retained {}",
            expired.len(),
            cache.len(),
        );

        expired
    }

    /// Returns true if the cache contains the corresponding transaction.
    fn contains(&self, tx_hash: &TxHash) -> bool {
        self.lock_cache().contains_key(tx_hash)
    }

    /// Number of cached entries.
    fn num_entries(&self) -> usize {
        self.lock_cache().len()
    }

    /// Validate the transaction corresponding to the given hash against the
    /// current ledger.
    fn validate(&self, tx_hash: &TxHash) -> TxManagerResult<()> {
        if let Some(context) = self.cached_context(tx_hash) {
            self.is_valid(context)
        } else {
            log::warn!(
                self.logger,
                "attempting to validate non-existent tx hash {:?}",
                tx_hash
            );
            Err(TxManagerError::NotInCache(vec![*tx_hash]))
        }
    }

    /// Combines the transactions that correspond to the given hashes.
    fn combine(&self, tx_hashes: &[TxHash]) -> TxManagerResult<Vec<TxHash>> {
        let tx_hashes: HashSet<&TxHash> = tx_hashes.iter().collect(); // Dedup

        let cache = self.lock_cache();
        let cache_entries = Self::get_cache_entries(&cache, tx_hashes.iter().copied())?;

        let tx_contexts = cache_entries
            .iter()
            .map(|entry| entry.context.clone())
            .collect::<Vec<_>>();

        // Perform the combine operation.
        Ok(self
            .untrusted
            .combine(&tx_contexts, MAX_TRANSACTIONS_PER_BLOCK))
    }

    /// Get an array of well-formed encrypted transactions and membership proofs
    /// that correspond to the provided tx hashes.
    ///
    /// # Arguments
    /// * `tx_hashes` - Hashes of well-formed transactions that are valid w.r.t.
    ///   the current ledger.
    fn tx_hashes_to_well_formed_encrypted_txs_and_proofs(
        &self,
        tx_hashes: &[TxHash],
    ) -> TxManagerResult<Vec<(WellFormedEncryptedTx, Vec<TxOutMembershipProof>)>> {
        let cache = self.lock_cache();
        let cache_entries = Self::get_cache_entries(&cache, tx_hashes.iter())?;

        cache_entries
            .into_iter()
            .map(|entry| {
                // Highest indices proofs must be w.r.t. the current ledger.
                // Recreating them here is a crude way to ensure that.
                let highest_index_proofs: Vec<_> = self
                    .untrusted
                    .get_tx_out_proof_of_memberships(entry.context.highest_indices())?;

                Ok((entry.encrypted_tx().clone(), highest_index_proofs))
            })
            .collect::<Result<Vec<(WellFormedEncryptedTx, Vec<TxOutMembershipProof>)>, TxManagerError>>()
    }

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
    ) -> TxManagerResult<EnclaveMessage<PeerSession>> {
        // Split `tx_hashes` into a list of found hashes and missing ones. This allows
        // us to return an error with the entire list of missing hashes.
        let (encrypted_txs, not_found) = {
            let cache = self.lock_cache();
            tx_hashes
                .iter()
                .map(|tx_hash| {
                    cache.get(tx_hash).map_or_else(
                        || (*tx_hash, None),
                        |entry| (*tx_hash, Some(entry.encrypted_tx().clone())),
                    )
                })
                .partition::<Vec<_>, _>(|(_tx_hash, result)| result.is_some())
        };

        // If we are missing any hashes, return error.
        if !not_found.is_empty() {
            let not_found_tx_hashes = not_found.into_iter().map(|(tx_hash, _)| tx_hash).collect();
            return Err(TxManagerError::NotInCache(not_found_tx_hashes));
        }

        // Proceed with producing encrypted txs for the given peer.
        let encrypted_txs: Vec<_> = encrypted_txs
            .into_iter()
            .map(|(_, result)| result.unwrap())
            .collect();

        Ok(self.enclave.txs_for_peer(&encrypted_txs, aad, peer)?)
    }

    /// Get the encrypted transaction corresponding to the given hash.
    fn get_encrypted_tx(&self, tx_hash: &TxHash) -> Option<WellFormedEncryptedTx> {
        self.lock_cache()
            .get(tx_hash)
            .map(|entry| entry.encrypted_tx().clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        tx_manager::untrusted_interfaces::MockUntrustedInterfaces,
        validators::DefaultTxManagerUntrustedInterfaces,
    };
    use mc_account_keys::AccountKey;
    use mc_blockchain_types::BlockVersion;
    use mc_common::logger::test_with_logger;
    use mc_consensus_enclave_mock::{
        ConsensusServiceMockEnclave, Error as EnclaveError, MockConsensusEnclave,
    };
    use mc_ledger_db::{
        test_utils::{
            add_txos_and_key_images_to_ledger, create_ledger, create_transaction, initialize_ledger,
        },
        Ledger,
    };
    use mc_transaction_core::validation::TransactionValidationError;
    use mockall::Sequence;
    use rand::{rngs::StdRng, SeedableRng};

    #[test_with_logger]
    // Should return Ok when a well-formed Tx is inserted.
    fn test_insert_ok(logger: Logger) {
        let tx_context = TxContext::default();
        let tx_hash = tx_context.tx_hash;

        let mut mock_untrusted = MockUntrustedInterfaces::new();
        // Untrusted's well-formed check should be called once each time
        // insert_propose_tx is called.
        mock_untrusted
            .expect_well_formed_check()
            .times(1)
            .return_const(Ok((0, vec![])));

        // The enclave's well-formed check also ought to be called, and should return
        // Ok.
        let mut mock_enclave = MockConsensusEnclave::new();

        let well_formed_encrypted_tx = WellFormedEncryptedTx::default();
        let well_formed_tx_context = WellFormedTxContext::new(
            0,
            tx_hash,
            Default::default(),
            Default::default(),
            Default::default(),
            Default::default(),
        );

        mock_enclave
            .expect_tx_is_well_formed()
            .times(1)
            .return_const(Ok((well_formed_encrypted_tx, well_formed_tx_context)));

        let tx_manager = TxManagerImpl::new(mock_enclave, mock_untrusted, logger);
        assert_eq!(tx_manager.num_entries(), 0);

        assert!(tx_manager.insert(tx_context).is_ok());
        assert_eq!(tx_manager.num_entries(), 1);
        assert!(tx_manager.lock_cache().contains_key(&tx_hash));
    }

    #[test_with_logger]
    // Should return Ok when a well-formed Tx is re-inserted.
    fn test_reinsert_ok(logger: Logger) {
        let tx_context = TxContext::default();
        let tx_hash = tx_context.tx_hash;

        let mut mock_untrusted = MockUntrustedInterfaces::new();
        // Untrusted's well-formed check should be called once each time
        // insert_propose_tx is called.
        mock_untrusted
            .expect_well_formed_check()
            .times(1)
            .return_const(Ok((0, vec![])));

        // The enclave's well-formed check also ought to be called, and should return
        // Ok.
        let mut mock_enclave = MockConsensusEnclave::new();

        let well_formed_encrypted_tx = WellFormedEncryptedTx::default();
        let well_formed_tx_context = WellFormedTxContext::new(
            0,
            tx_hash,
            Default::default(),
            Default::default(),
            Default::default(),
            Default::default(),
        );

        mock_enclave
            .expect_tx_is_well_formed()
            .times(1)
            .return_const(Ok((well_formed_encrypted_tx, well_formed_tx_context)));

        let tx_manager = TxManagerImpl::new(mock_enclave, mock_untrusted, logger);
        assert_eq!(tx_manager.num_entries(), 0);

        assert!(tx_manager.insert(tx_context.clone()).is_ok());
        assert_eq!(tx_manager.num_entries(), 1);
        assert!(tx_manager.lock_cache().contains_key(&tx_hash));

        // Re-inserting should also be Ok.
        assert!(tx_manager.insert(tx_context).is_ok());
        assert_eq!(tx_manager.num_entries(), 1);
        assert!(tx_manager.lock_cache().contains_key(&tx_hash));
    }

    #[test_with_logger]
    // Should return return an error when a not well-formed Tx is inserted.
    // Here, the untrusted system says the Tx is not well-formed.
    fn test_insert_error_untrusted(logger: Logger) {
        let tx_context = TxContext::default();

        let mut mock_untrusted = MockUntrustedInterfaces::new();
        // Untrusted's well-formed check should be called once each time
        // insert_propose_tx is called.
        mock_untrusted
            .expect_well_formed_check()
            .times(1)
            .return_const(Err(TransactionValidationError::ContainsSpentKeyImage));

        // This should not be called.
        let mock_enclave = MockConsensusEnclave::new();

        let tx_manager = TxManagerImpl::new(mock_enclave, mock_untrusted, logger);
        assert!(tx_manager.insert(tx_context).is_err());
        assert_eq!(tx_manager.num_entries(), 0);
    }

    #[test_with_logger]
    // Should return return an error when a not well-formed Tx is inserted.
    // Here, the enclave says the Tx is not well-formed.
    fn test_insert_error_trusted(logger: Logger) {
        let tx_context = TxContext::default();

        let mut mock_untrusted = MockUntrustedInterfaces::new();
        // Untrusted's well-formed check should be called once each time
        // insert_propose_tx is called.
        mock_untrusted
            .expect_well_formed_check()
            .times(1)
            .return_const(Ok((0, vec![])));

        // This should be called, and return an error.
        let mut mock_enclave = MockConsensusEnclave::new();
        mock_enclave
            .expect_tx_is_well_formed()
            .times(1)
            .return_const(Err(EnclaveError::Signature));

        let tx_manager = TxManagerImpl::new(mock_enclave, mock_untrusted, logger);
        assert!(tx_manager.insert(tx_context).is_err());
        assert_eq!(tx_manager.num_entries(), 0);
    }

    /// What the enclave says about a well-formed transaction with the given
    /// hash.
    fn well_formed(tx_hash: TxHash) -> (WellFormedEncryptedTx, WellFormedTxContext) {
        let well_formed_tx_context = WellFormedTxContext::new(
            0,
            tx_hash,
            Default::default(),
            Default::default(),
            Default::default(),
            Default::default(),
        );
        (WellFormedEncryptedTx::default(), well_formed_tx_context)
    }

    #[test_with_logger]
    // A proposed Tx that is well-formed and valid is cached.
    fn test_insert_proposed_ok(logger: Logger) {
        let tx_context = TxContext::default();
        let tx_hash = tx_context.tx_hash;

        let mut mock_untrusted = MockUntrustedInterfaces::new();
        mock_untrusted
            .expect_well_formed_check()
            .times(1)
            .return_const(Ok((0, vec![])));
        mock_untrusted
            .expect_is_valid()
            .times(1)
            .return_const(Ok(()));

        let mut mock_enclave = MockConsensusEnclave::new();
        mock_enclave
            .expect_tx_is_well_formed()
            .times(1)
            .return_const(Ok(well_formed(tx_hash)));

        let tx_manager = TxManagerImpl::new(mock_enclave, mock_untrusted, logger);
        assert_eq!(tx_manager.insert_proposed(tx_context).unwrap(), tx_hash);
        assert_eq!(tx_manager.num_entries(), 1);
        assert!(tx_manager.contains(&tx_hash));
    }

    #[test_with_logger]
    // A proposed Tx that is not well-formed is not cached, and is not validated.
    fn test_insert_proposed_not_well_formed(logger: Logger) {
        let mut mock_untrusted = MockUntrustedInterfaces::new();
        mock_untrusted
            .expect_well_formed_check()
            .times(1)
            .return_const(Ok((0, vec![])));
        mock_untrusted.expect_is_valid().never();

        let mut mock_enclave = MockConsensusEnclave::new();
        mock_enclave
            .expect_tx_is_well_formed()
            .times(1)
            .return_const(Err(EnclaveError::Signature));

        let tx_manager = TxManagerImpl::new(mock_enclave, mock_untrusted, logger);
        assert!(tx_manager.insert_proposed(TxContext::default()).is_err());
        assert_eq!(tx_manager.num_entries(), 0);
    }

    #[test_with_logger]
    // Proposed Txs that are well-formed but not valid are not cached, however
    // many of them are proposed.
    fn test_insert_proposed_not_valid(logger: Logger) {
        const NUM_PROPOSALS: u32 = 10_000;

        let mut mock_untrusted = MockUntrustedInterfaces::new();
        mock_untrusted
            .expect_well_formed_check()
            .return_const(Ok((0, vec![])));
        mock_untrusted
            .expect_is_valid()
            .times(NUM_PROPOSALS as usize)
            .return_const(Err(TransactionValidationError::ContainsSpentKeyImage));

        let mut mock_enclave = MockConsensusEnclave::new();
        mock_enclave
            .expect_tx_is_well_formed()
            .times(NUM_PROPOSALS as usize)
            .return_const(Ok(well_formed(TxHash::default())));

        let tx_manager = TxManagerImpl::new(mock_enclave, mock_untrusted, logger);

        // Each proposal is a different transaction.
        for i in 0..NUM_PROPOSALS {
            let mut tx_hash = [0u8; 32];
            tx_hash[..4].copy_from_slice(&i.to_le_bytes());
            let tx_context = TxContext {
                tx_hash: TxHash(tx_hash),
                ..Default::default()
            };

            assert!(matches!(
                tx_manager.insert_proposed(tx_context),
                Err(TxManagerError::TransactionValidation(
                    TransactionValidationError::ContainsSpentKeyImage
                ))
            ));
        }

        assert_eq!(tx_manager.num_entries(), 0);
    }

    #[test_with_logger]
    // Proposing a Tx that is already cached validates it again, and leaves it in
    // the cache whatever the result.
    fn test_insert_proposed_already_cached(logger: Logger) {
        let tx_context = TxContext::default();
        let tx_hash = tx_context.tx_hash;

        let mut mock_untrusted = MockUntrustedInterfaces::new();
        // The well-formed checks are only done the first time.
        mock_untrusted
            .expect_well_formed_check()
            .times(1)
            .return_const(Ok((0, vec![])));

        // The Tx is valid when it is first proposed, and no longer valid after that.
        let mut seq = Sequence::new();
        mock_untrusted
            .expect_is_valid()
            .times(2)
            .in_sequence(&mut seq)
            .return_const(Ok(()));
        mock_untrusted
            .expect_is_valid()
            .times(1)
            .in_sequence(&mut seq)
            .return_const(Err(TransactionValidationError::ContainsSpentKeyImage));

        let mut mock_enclave = MockConsensusEnclave::new();
        mock_enclave
            .expect_tx_is_well_formed()
            .times(1)
            .return_const(Ok(well_formed(tx_hash)));

        let tx_manager = TxManagerImpl::new(mock_enclave, mock_untrusted, logger);

        assert!(tx_manager.insert_proposed(tx_context.clone()).is_ok());
        assert!(tx_manager.insert_proposed(tx_context.clone()).is_ok());
        assert_eq!(tx_manager.num_entries(), 1);

        assert!(matches!(
            tx_manager.insert_proposed(tx_context),
            Err(TxManagerError::TransactionValidation(
                TransactionValidationError::ContainsSpentKeyImage
            ))
        ));
        assert_eq!(tx_manager.num_entries(), 1);
    }

    #[test_with_logger]
    // Proposed Txs are validated against the ledger: one that has expired, or that
    // spends an input that is already spent, is not cached. Consensus can still
    // add such a Tx to the cache.
    fn test_insert_proposed_checks_ledger(logger: Logger) {
        let mut rng: StdRng = SeedableRng::from_seed([79u8; 32]);
        let block_version = BlockVersion::MAX;
        let sender = AccountKey::random(&mut rng);
        let recipient = AccountKey::random(&mut rng).default_subaddress();
        let mut ledger = create_ledger();
        initialize_ledger(block_version, &mut ledger, 1, &sender, &mut rng);
        let tx_outs = ledger.get_block_contents(0).unwrap().outputs;

        let tx_manager = TxManagerImpl::new(
            ConsensusServiceMockEnclave::default(),
            DefaultTxManagerUntrustedInterfaces::new(ledger.clone()),
            logger,
        );

        // A Tx whose tombstone block is the block that is being built.
        let num_blocks = ledger.num_blocks().unwrap();
        let expired_tx = create_transaction(
            block_version,
            &ledger,
            &tx_outs[0],
            &sender,
            &recipient,
            num_blocks,
            &mut rng,
        );
        assert!(matches!(
            tx_manager.insert_proposed(ConsensusServiceMockEnclave::tx_to_tx_context(&expired_tx)),
            Err(TxManagerError::TransactionValidation(
                TransactionValidationError::TombstoneBlockExceeded
            ))
        ));
        assert_eq!(tx_manager.num_entries(), 0);

        // Spend an input, by adding a Tx that spends it to the ledger.
        let spending_tx = create_transaction(
            block_version,
            &ledger,
            &tx_outs[1],
            &sender,
            &recipient,
            num_blocks + 10,
            &mut rng,
        );
        add_txos_and_key_images_to_ledger(
            &mut ledger,
            block_version,
            spending_tx.prefix.outputs.clone(),
            spending_tx.key_images(),
            &mut rng,
        )
        .unwrap();

        // Any number of different Txs can be made that spend the same input again.
        let num_blocks = ledger.num_blocks().unwrap();
        let double_spends: Vec<_> = (0..5)
            .map(|_| {
                create_transaction(
                    block_version,
                    &ledger,
                    &tx_outs[1],
                    &sender,
                    &recipient,
                    num_blocks + 10,
                    &mut rng,
                )
            })
            .collect();
        for tx in &double_spends {
            assert!(matches!(
                tx_manager.insert_proposed(ConsensusServiceMockEnclave::tx_to_tx_context(tx)),
                Err(TxManagerError::TransactionValidation(
                    TransactionValidationError::ContainsSpentKeyImage
                ))
            ));
        }
        assert_eq!(tx_manager.num_entries(), 0);

        // A Tx that spends an unspent input is cached.
        let valid_tx = create_transaction(
            block_version,
            &ledger,
            &tx_outs[2],
            &sender,
            &recipient,
            num_blocks + 10,
            &mut rng,
        );
        let valid_tx_context = ConsensusServiceMockEnclave::tx_to_tx_context(&valid_tx);
        assert!(tx_manager.insert_proposed(valid_tx_context.clone()).is_ok());
        assert!(tx_manager.insert_proposed(valid_tx_context).is_ok());
        assert_eq!(tx_manager.num_entries(), 1);

        // A Tx that consensus refers to is cached without being validated.
        assert!(tx_manager
            .insert(ConsensusServiceMockEnclave::tx_to_tx_context(
                &double_spends[0]
            ))
            .is_ok());
        assert_eq!(tx_manager.num_entries(), 2);
    }

    #[test_with_logger]
    // Should remove all transactions that have expired by the given slot.
    fn test_remove_expired(logger: Logger) {
        let mock_untrusted = MockUntrustedInterfaces::new();
        let mock_enclave = MockConsensusEnclave::new();
        let tx_manager = TxManagerImpl::new(mock_enclave, mock_untrusted, logger);

        // Fill the cache with entries that have different tombstone blocks.
        for tombstone_block in 10..24 {
            let context = WellFormedTxContext::new(
                Default::default(),
                TxHash([tombstone_block as u8; 32]),
                tombstone_block,
                Default::default(),
                Default::default(),
                Default::default(),
            );

            let cache_entry = CacheEntry {
                encrypted_tx: Default::default(),
                context: Arc::new(context.clone()),
                last_active: LastActive::SinceLastCall,
            };

            tx_manager
                .cache
                .lock()
                .unwrap()
                .insert(*context.tx_hash(), cache_entry);
        }

        assert_eq!(tx_manager.num_entries(), 14);

        // All the transactions are active, so only the tombstone block counts.
        let active: Vec<TxHash> = (10..24).map(|i| TxHash([i as u8; 32])).collect();

        {
            // By block index 9, none have expired.
            let removed = tx_manager.remove_expired(9, 0, &active);
            assert_eq!(removed.len(), 0);
            assert_eq!(tx_manager.num_entries(), 14);
        }

        {
            // By block index 10, one has expired.
            let removed = tx_manager.remove_expired(10, 0, &active);
            assert_eq!(removed.len(), 1);
            assert_eq!(tx_manager.num_entries(), 13);
        }

        {
            // By block index 15, some have expired.
            let removed = tx_manager.remove_expired(15, 0, &active);
            assert_eq!(removed.len(), 5);
            assert_eq!(tx_manager.num_entries(), 8);
        }

        {
            // By block index 24, all have expired.
            let removed = tx_manager.remove_expired(24, 0, &active);
            assert_eq!(removed.len(), 8);
            assert_eq!(tx_manager.num_entries(), 0);
        }
    }

    /// A cache entry for a transaction with the given hash, that is nowhere
    /// near its tombstone block.
    fn cache_entry(tx_hash: TxHash) -> CacheEntry {
        let context = WellFormedTxContext::new(
            0,
            tx_hash,
            u64::MAX,
            Default::default(),
            Default::default(),
            Default::default(),
        );
        CacheEntry {
            encrypted_tx: Default::default(),
            context: Arc::new(context),
            last_active: LastActive::SinceLastCall,
        }
    }

    #[test_with_logger]
    // A transaction that is no longer active is kept for `retention` slots, and
    // is then removed.
    fn test_remove_expired_idle(logger: Logger) {
        // With a retention of zero, a transaction still survives the call in which
        // it is active.
        for (retention, expected_calls_kept) in [(0, 1), (1, 1), (2, 2), (3, 3)] {
            let tx_manager = TxManagerImpl::new(
                MockConsensusEnclave::new(),
                MockUntrustedInterfaces::new(),
                logger.clone(),
            );
            let tx_hash = TxHash([1u8; 32]);
            // One call per slot.
            let mut slots = 10..;
            let mut remove_expired =
                || tx_manager.remove_expired(slots.next().unwrap(), retention, &[]);

            // Slots pass before the transaction is added.
            for _ in 0..5 {
                assert!(remove_expired().is_empty());
            }
            tx_manager.store(tx_hash, cache_entry(tx_hash));

            // It is active in the first call after it was added.
            assert!(remove_expired().is_empty());
            assert!(tx_manager.contains(&tx_hash));

            for _ in 1..expected_calls_kept {
                assert!(remove_expired().is_empty());
                assert!(tx_manager.contains(&tx_hash));
            }

            let removed = remove_expired();
            assert_eq!(removed.len(), 1);
            assert!(removed.contains(&tx_hash));
            assert_eq!(tx_manager.num_entries(), 0);
        }
    }

    #[test_with_logger]
    // A transaction that is active is not removed. Once it is no longer active,
    // it is kept for `retention` more slots.
    fn test_remove_expired_keeps_active_txs(logger: Logger) {
        for retention in [1, 2, 3] {
            let tx_manager = TxManagerImpl::new(
                MockConsensusEnclave::new(),
                MockUntrustedInterfaces::new(),
                logger.clone(),
            );
            let active = TxHash([1u8; 32]);
            let idle = TxHash([2u8; 32]);
            tx_manager.store(active, cache_entry(active));
            tx_manager.store(idle, cache_entry(idle));
            // One call per slot.
            let mut slots = 10..;

            // The transaction that is not active is removed, the other one stays.
            let num_removed: usize = (0..10)
                .map(|_| {
                    tx_manager
                        .remove_expired(slots.next().unwrap(), retention, &[active])
                        .len()
                })
                .sum();
            assert_eq!(num_removed, 1);
            assert!(tx_manager.contains(&active));
            assert!(!tx_manager.contains(&idle));

            // A hash that is not in the cache is ignored.
            assert!(tx_manager
                .remove_expired(slots.next().unwrap(), retention, &[active, idle])
                .is_empty());
            assert_eq!(tx_manager.num_entries(), 1);

            // It was last active in the previous call.
            for _ in 1..retention {
                assert!(tx_manager
                    .remove_expired(slots.next().unwrap(), retention, &[])
                    .is_empty());
                assert!(tx_manager.contains(&active));
            }
            let removed = tx_manager.remove_expired(slots.next().unwrap(), retention, &[]);
            assert_eq!(removed.len(), 1);
            assert!(!tx_manager.contains(&active));
        }
    }

    #[test_with_logger]
    // The retention is counted in slots, whatever the number of calls is.
    fn test_remove_expired_idle_is_by_slot(logger: Logger) {
        let tx_manager = TxManagerImpl::new(
            MockConsensusEnclave::new(),
            MockUntrustedInterfaces::new(),
            logger,
        );
        let retention = 2;

        // The transaction is active in slot 10.
        let tx_hash = TxHash([1u8; 32]);
        tx_manager.store(tx_hash, cache_entry(tx_hash));
        assert!(tx_manager.remove_expired(10, retention, &[]).is_empty());

        // More calls for the same slot, and for the next one, keep it.
        for slot_index in [10, 10, 10, 11, 11, 11] {
            assert!(tx_manager
                .remove_expired(slot_index, retention, &[])
                .is_empty());
        }
        assert!(tx_manager.contains(&tx_hash));

        // It is removed two slots after it was last active.
        assert_eq!(tx_manager.remove_expired(12, retention, &[]).len(), 1);
        assert!(!tx_manager.contains(&tx_hash));

        // When slots are skipped, a single call removes it.
        tx_manager.store(tx_hash, cache_entry(tx_hash));
        assert!(tx_manager.remove_expired(20, retention, &[]).is_empty());
        assert_eq!(tx_manager.remove_expired(1000, retention, &[]).len(), 1);
        assert_eq!(tx_manager.num_entries(), 0);
    }

    #[test_with_logger]
    // Proposing a cached transaction again marks it as active: it is not removed
    // before the proposer had the chance to submit it to consensus.
    fn test_insert_proposed_marks_cached_tx_as_active(logger: Logger) {
        let tx_context = TxContext::default();
        let tx_hash = tx_context.tx_hash;

        let mut mock_untrusted = MockUntrustedInterfaces::new();
        mock_untrusted.expect_is_valid().return_const(Ok(()));

        let tx_manager = TxManagerImpl::new(MockConsensusEnclave::new(), mock_untrusted, logger);
        let retention = 1;

        // The transaction was last active in slot 10, and is about to be removed.
        tx_manager.store(tx_hash, cache_entry(tx_hash));
        assert!(tx_manager.remove_expired(10, retention, &[]).is_empty());

        // It is proposed again, so the next call keeps it...
        assert!(tx_manager.insert_proposed(tx_context).is_ok());
        assert!(tx_manager.remove_expired(11, retention, &[]).is_empty());
        assert!(tx_manager.contains(&tx_hash));

        // ...and it is removed by the call after that.
        assert_eq!(tx_manager.remove_expired(12, retention, &[]).len(), 1);
        assert!(!tx_manager.contains(&tx_hash));
    }

    #[test_with_logger]
    // A cached transaction that is removed while it is being validated is added to
    // the cache again: a proposed transaction that is accepted is always cached.
    fn test_insert_proposed_tx_removed_while_validated(logger: Logger) {
        let tx_context = TxContext::default();
        let tx_hash = tx_context.tx_hash;

        // Gives the validity check access to the cache.
        type Cache = Arc<Mutex<HashMap<TxHash, CacheEntry>>>;
        let cache: Arc<Mutex<Option<Cache>>> = Arc::new(Mutex::new(None));

        let mut mock_untrusted = MockUntrustedInterfaces::new();
        let mut seq = Sequence::new();
        {
            // The cached transaction is removed while it is being validated.
            let cache = cache.clone();
            mock_untrusted
                .expect_is_valid()
                .times(1)
                .in_sequence(&mut seq)
                .returning(move |_context| {
                    let cache = cache.lock().unwrap();
                    cache.as_ref().unwrap().lock().unwrap().clear();
                    Ok(())
                });
        }

        // It then goes through the checks of a new transaction.
        mock_untrusted
            .expect_well_formed_check()
            .times(1)
            .in_sequence(&mut seq)
            .return_const(Ok((0, vec![])));
        mock_untrusted
            .expect_is_valid()
            .times(1)
            .in_sequence(&mut seq)
            .return_const(Ok(()));

        let mut mock_enclave = MockConsensusEnclave::new();
        mock_enclave
            .expect_tx_is_well_formed()
            .times(1)
            .return_const(Ok(well_formed(tx_hash)));

        let tx_manager = TxManagerImpl::new(mock_enclave, mock_untrusted, logger);
        *cache.lock().unwrap() = Some(tx_manager.cache.clone());

        tx_manager.store(tx_hash, cache_entry(tx_hash));

        assert!(tx_manager.insert_proposed(tx_context).is_ok());
        assert!(tx_manager.contains(&tx_hash));
        assert!(tx_manager.get_encrypted_tx(&tx_hash).is_some());
    }

    #[test_with_logger]
    // Should return Ok if the transaction is in the cache and is valid.
    fn test_validate_ok(logger: Logger) {
        let tx_context = TxContext::default();

        let mut mock_untrusted = MockUntrustedInterfaces::new();

        // Untrusted's validate check should be called and return Ok.
        mock_untrusted
            .expect_is_valid()
            .times(1)
            .return_const(Ok(()));

        // The enclave is not called because its checks are "well-formed-ness" checks.
        let mock_enclave = MockConsensusEnclave::new();

        let tx_manager = TxManagerImpl::new(mock_enclave, mock_untrusted, logger);

        // Add this transaction to the cache.
        let cache_entry = CacheEntry {
            encrypted_tx: Default::default(),
            context: Arc::new(Default::default()),
            last_active: LastActive::SinceLastCall,
        };
        tx_manager
            .cache
            .lock()
            .unwrap()
            .insert(tx_context.tx_hash, cache_entry);

        assert!(tx_manager.validate(&tx_context.tx_hash).is_ok());
    }

    #[test_with_logger]
    // Should return Err if the transaction is not in the cache.
    fn test_validate_err_not_in_cache(logger: Logger) {
        let tx_context = TxContext::default();

        // The method should return before calling untrusted.
        let mock_untrusted = MockUntrustedInterfaces::new();

        // The enclave is not called because its checks are "well-formed-ness" checks.
        let mock_enclave = MockConsensusEnclave::new();

        let tx_manager = TxManagerImpl::new(mock_enclave, mock_untrusted, logger);
        match tx_manager.validate(&tx_context.tx_hash) {
            Err(TxManagerError::NotInCache(_)) => {} // This is expected.
            _ => panic!(),
        }
    }

    #[test_with_logger]
    // Should return Err if the transaction is in the cache (i.e., well-formed) but
    // not valid.
    fn test_validate_err_not_valid(logger: Logger) {
        let tx_context = TxContext::default();

        // The method should return before calling untrusted.
        let mut mock_untrusted = MockUntrustedInterfaces::new();

        // Untrusted's validate check should be called and return Err.
        mock_untrusted
            .expect_is_valid()
            .times(1)
            .return_const(Err(TransactionValidationError::ContainsSpentKeyImage));

        // The enclave is not called because its checks are "well-formed-ness" checks.
        let mock_enclave = MockConsensusEnclave::new();

        let tx_manager = TxManagerImpl::new(mock_enclave, mock_untrusted, logger);

        // Add this transaction to the cache.
        let cache_entry = CacheEntry {
            encrypted_tx: Default::default(),
            context: Arc::new(Default::default()),
            last_active: LastActive::SinceLastCall,
        };
        tx_manager
            .cache
            .lock()
            .unwrap()
            .insert(tx_context.tx_hash, cache_entry);

        match tx_manager.validate(&tx_context.tx_hash) {
            Err(TxManagerError::TransactionValidation(
                TransactionValidationError::ContainsSpentKeyImage,
            )) => {} // This is expected.
            _ => panic!(),
        }
    }

    #[test_with_logger]
    // Should return Ok if the transactions are in the cache.
    fn test_combine_ok(logger: Logger) {
        let tx_hashes: Vec<_> = (0..10).map(|i| TxHash([i as u8; 32])).collect();

        let mut mock_untrusted = MockUntrustedInterfaces::new();
        let expected: Vec<_> = tx_hashes.iter().take(5).cloned().collect();
        mock_untrusted
            .expect_combine()
            .times(1)
            .return_const(expected.clone());

        let mock_enclave = MockConsensusEnclave::new();
        let tx_manager = TxManagerImpl::new(mock_enclave, mock_untrusted, logger);

        // Add transactions to the cache.
        for tx_hash in &tx_hashes {
            let context = WellFormedTxContext::new(
                Default::default(),
                *tx_hash,
                Default::default(),
                Default::default(),
                Default::default(),
                Default::default(),
            );

            let cache_entry = CacheEntry {
                encrypted_tx: Default::default(),
                context: Arc::new(context.clone()),
                last_active: LastActive::SinceLastCall,
            };

            tx_manager
                .cache
                .lock()
                .unwrap()
                .insert(*context.tx_hash(), cache_entry);
        }
        assert_eq!(tx_manager.num_entries(), tx_hashes.len());

        match tx_manager.combine(&tx_hashes) {
            Ok(combined) => assert_eq!(combined, expected),
            _ => panic!(),
        }
    }

    #[test_with_logger]
    // Should return Err if any transaction is not in the cache.
    fn test_combine_err_not_in_cache(logger: Logger) {
        let n_transactions = 10;
        let tx_hashes: Vec<_> = (0..n_transactions).map(|i| TxHash([i as u8; 32])).collect();

        // UntrustedInterfaces should not be called.
        let mock_untrusted = MockUntrustedInterfaces::new();

        // ConsensusEnclave should not be called.
        let mock_enclave = MockConsensusEnclave::new();
        let tx_manager = TxManagerImpl::new(mock_enclave, mock_untrusted, logger);

        // Add some transactions, but not all, to the cache.
        for tx_hash in &tx_hashes[2..] {
            let context = WellFormedTxContext::new(
                Default::default(),
                *tx_hash,
                Default::default(),
                Default::default(),
                Default::default(),
                Default::default(),
            );

            let cache_entry = CacheEntry {
                encrypted_tx: Default::default(),
                context: Arc::new(context.clone()),
                last_active: LastActive::SinceLastCall,
            };

            tx_manager
                .cache
                .lock()
                .unwrap()
                .insert(*context.tx_hash(), cache_entry);
        }

        assert!(tx_manager.combine(&tx_hashes).is_err());
    }

    // TODO: tx_hashed_to_block should provide correct proofs for highest indices

    #[test_with_logger]
    // Should return correct well formed encrypted txs and proofs when all
    // transactions are in the cache.
    fn test_tx_hashes_to_well_formed_encrypted_txs_and_proofs_ok(logger: Logger) {
        let tx_hashes = vec![TxHash([7u8; 32]), TxHash([44u8; 32]), TxHash([3u8; 32])];

        let mut mock_untrusted = MockUntrustedInterfaces::new();

        let highest_index_proofs = vec![
            TxOutMembershipProof::new(1, 2, vec![]),
            TxOutMembershipProof::new(3, 4, vec![]),
        ];
        // Should get "highest index proofs" once per transaction.
        mock_untrusted
            .expect_get_tx_out_proof_of_memberships()
            .times(tx_hashes.len())
            .return_const(Ok(highest_index_proofs));

        let mock_enclave = MockConsensusEnclave::new();
        let tx_manager = TxManagerImpl::new(mock_enclave, mock_untrusted, logger);

        // All transactions must be in the cache.
        for tx_hash in &tx_hashes {
            let cache_entry = CacheEntry {
                encrypted_tx: WellFormedEncryptedTx(tx_hash.to_vec()),
                context: Arc::new(Default::default()),
                last_active: LastActive::SinceLastCall,
            };
            tx_manager.lock_cache().insert(*tx_hash, cache_entry);
        }

        let well_formed_encrypted_txs_with_proofs = tx_manager
            .tx_hashes_to_well_formed_encrypted_txs_and_proofs(&tx_hashes[..])
            .unwrap();
        assert_eq!(well_formed_encrypted_txs_with_proofs.len(), tx_hashes.len());

        assert_eq!(
            well_formed_encrypted_txs_with_proofs[0].0 .0,
            tx_hashes[0].to_vec()
        );
        assert_eq!(
            well_formed_encrypted_txs_with_proofs[1].0 .0,
            tx_hashes[1].to_vec()
        );

        assert_eq!(
            well_formed_encrypted_txs_with_proofs[2].0 .0,
            tx_hashes[2].to_vec()
        );
    }

    #[test_with_logger]
    // Should return TxManagerError::NotInCache if any transactions are not in the
    // cache.
    fn test_tx_hashes_to_well_formed_encrypted_txs_and_proofs_missing_hashes(logger: Logger) {
        let tx_manager = TxManagerImpl::new(
            MockConsensusEnclave::new(),
            MockUntrustedInterfaces::new(),
            logger,
        );

        let mut tx_hashes = vec![TxHash([7u8; 32]), TxHash([44u8; 32]), TxHash([3u8; 32])];

        // Add three transactions to the cache.
        for tx_hash in &tx_hashes {
            let cache_entry = CacheEntry {
                encrypted_tx: Default::default(),
                context: Arc::new(Default::default()),
                last_active: LastActive::SinceLastCall,
            };
            tx_manager.lock_cache().insert(*tx_hash, cache_entry);
        }

        // This transaction is not in the cache.
        let not_in_cache = TxHash([66u8; 32]);
        tx_hashes.insert(2, not_in_cache);

        match tx_manager.tx_hashes_to_well_formed_encrypted_txs_and_proofs(&tx_hashes[..]) {
            Ok(_) => {
                panic!();
            }
            Err(TxManagerError::NotInCache(hashes)) => {
                // This is expected.
                assert_eq!(hashes, vec![not_in_cache]);
            }
            Err(e) => panic!("Unexpected error {e:?}"),
        }
    }

    #[test_with_logger]
    // Should call enclave.txs_for_peer
    fn test_encrypt_for_peer_ok(logger: Logger) {
        let mock_untrusted = MockUntrustedInterfaces::new();
        let mut mock_enclave = MockConsensusEnclave::new();

        // This should be called to perform the encryption.
        mock_enclave
            .expect_txs_for_peer()
            .times(1)
            .return_const(Ok(EnclaveMessage::default()));

        let tx_manager = TxManagerImpl::new(mock_enclave, mock_untrusted, logger);

        // Add transactions to the cache.
        let tx_hashes: Vec<_> = (0..10).map(|i| TxHash([i as u8; 32])).collect();
        for tx_hash in &tx_hashes {
            let context = WellFormedTxContext::new(
                Default::default(),
                *tx_hash,
                Default::default(),
                Default::default(),
                Default::default(),
                Default::default(),
            );

            let cache_entry = CacheEntry {
                encrypted_tx: Default::default(),
                context: Arc::new(context.clone()),
                last_active: LastActive::SinceLastCall,
            };

            tx_manager
                .cache
                .lock()
                .unwrap()
                .insert(*context.tx_hash(), cache_entry);
        }
        assert_eq!(tx_manager.num_entries(), tx_hashes.len());

        let aad = "Additional authenticated data";
        let peer = PeerSession::default();
        assert!(tx_manager
            .encrypt_for_peer(&tx_hashes, aad.as_bytes(), &peer)
            .is_ok());
    }

    #[test_with_logger]
    // Should return an error if any transaction is not in the cache.
    fn test_encrypt_for_peer_err_not_in_cache(logger: Logger) {
        let mock_untrusted = MockUntrustedInterfaces::new();
        let mock_enclave = MockConsensusEnclave::new();

        let tx_manager = TxManagerImpl::new(mock_enclave, mock_untrusted, logger);
        assert_eq!(tx_manager.num_entries(), 0);

        let tx_hashes: Vec<_> = (0..10).map(|i| TxHash([i as u8; 32])).collect();
        let aad = "Additional authenticated data";
        let peer = PeerSession::default();
        match tx_manager.encrypt_for_peer(&tx_hashes, aad.as_bytes(), &peer) {
            Err(TxManagerError::NotInCache(_)) => {} // This is expected.
            _ => panic!(),
        }
    }

    #[test_with_logger]
    // Should return an error if enclave.txs_for_peer returns an error.
    fn test_encrypt_for_peer_err_enclave_error(logger: Logger) {
        let mock_untrusted = MockUntrustedInterfaces::new();
        let mut mock_enclave = MockConsensusEnclave::new();

        // This should be called and should return an error.
        mock_enclave
            .expect_txs_for_peer()
            .times(1)
            .return_const(Err(EnclaveError::Signature));

        let tx_manager = TxManagerImpl::new(mock_enclave, mock_untrusted, logger);

        // Add transactions to the cache.
        let tx_hashes: Vec<_> = (0..10).map(|i| TxHash([i as u8; 32])).collect();
        for tx_hash in &tx_hashes {
            let context = WellFormedTxContext::new(
                Default::default(),
                *tx_hash,
                Default::default(),
                Default::default(),
                Default::default(),
                Default::default(),
            );

            let cache_entry = CacheEntry {
                encrypted_tx: Default::default(),
                context: Arc::new(context.clone()),
                last_active: LastActive::SinceLastCall,
            };

            tx_manager
                .cache
                .lock()
                .unwrap()
                .insert(*context.tx_hash(), cache_entry);
        }
        assert_eq!(tx_manager.num_entries(), tx_hashes.len());

        let aad = "Additional authenticated data";
        let peer = PeerSession::default();

        match tx_manager.encrypt_for_peer(&tx_hashes, aad.as_bytes(), &peer) {
            Err(TxManagerError::Enclave(EnclaveError::Signature)) => {} // This is expected.
            _ => panic!(),
        }
    }

    #[test_with_logger]
    // Should return cache_entry.encrypted_tx if it is in the cache.
    fn test_get_encrypted_tx(logger: Logger) {
        let mock_untrusted = MockUntrustedInterfaces::new();
        let mock_enclave = MockConsensusEnclave::new();
        let tx_manager = TxManagerImpl::new(mock_enclave, mock_untrusted, logger);

        // Add a transaction to the cache.
        let cache_entry = CacheEntry {
            encrypted_tx: WellFormedEncryptedTx(vec![1, 2, 3]),
            context: Default::default(),
            last_active: LastActive::SinceLastCall,
        };

        let tx_hash = TxHash([1u8; 32]);
        tx_manager
            .cache
            .lock()
            .unwrap()
            .insert(tx_hash, cache_entry);

        // Get something that is in the cache.
        assert_eq!(
            tx_manager.get_encrypted_tx(&tx_hash),
            Some(WellFormedEncryptedTx(vec![1, 2, 3]))
        );

        // Get something that is not in the cache.
        assert_eq!(tx_manager.get_encrypted_tx(&TxHash([88u8; 32])), None);
    }

    #[test_with_logger]
    // Should return the number of elements in the cache.
    fn test_get_num_entries(logger: Logger) {
        let mock_untrusted = MockUntrustedInterfaces::new();
        let mock_enclave = MockConsensusEnclave::new();
        let tx_manager = TxManagerImpl::new(mock_enclave, mock_untrusted, logger);

        // Initially, the cache is empty.
        assert_eq!(tx_manager.num_entries(), 0);

        // Add transactions to the cache.
        let tx_hashes: Vec<_> = (0..10).map(|i| TxHash([i as u8; 32])).collect();
        for tx_hash in &tx_hashes {
            let context = WellFormedTxContext::new(
                Default::default(),
                *tx_hash,
                Default::default(),
                Default::default(),
                Default::default(),
                Default::default(),
            );

            let cache_entry = CacheEntry {
                encrypted_tx: Default::default(),
                context: Arc::new(context.clone()),
                last_active: LastActive::SinceLastCall,
            };

            tx_manager
                .cache
                .lock()
                .unwrap()
                .insert(*context.tx_hash(), cache_entry);
        }
        assert_eq!(tx_manager.num_entries(), tx_hashes.len());
    }
}
