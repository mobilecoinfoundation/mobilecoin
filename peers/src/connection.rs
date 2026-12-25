// Copyright (c) 2018-2022 The MobileCoin Foundation

//! Peer-to-Peer Networking with SGX.

use crate::{
    consensus_msg::{ConsensusMsg, TxProposeAAD},
    error::{Error, PeerAttestationError, Result},
    limited_methods::{get_blocks, get_last_block_info, get_txs},
    traits::ConsensusConnection,
};
use core::fmt::{Display, Formatter, Result as FmtResult};
use grpcio::{ChannelBuilder, Environment, Error as GrpcError, ResourceQuota};
use mc_attest_api::attest::AttestedApiClient;
use mc_attest_core::EvidenceKind;
use mc_attest_enclave_api::PeerSession;
use mc_blockchain_types::{Block, BlockID, BlockIndex};
use mc_common::{
    logger::{log, o, Logger},
    trace_time, NodeID, ResponderId,
};
use mc_connection::{
    AttestedConnection, BlockInfo, BlockchainConnection, Connection, Error as ConnectionError,
    Result as ConnectionResult,
};
use mc_consensus_api::{
    blockchain,
    consensus_common::{BlockchainApiClient, BlocksRequest},
    consensus_peer::{
        get_txs_response::Payload, ConsensusMsg as GrpcConsensusMsg, ConsensusMsgResponse,
        ConsensusPeerApiClient, GetTxsRequest as GrpcFetchTxsRequest,
    },
    ConversionError,
};
use mc_consensus_enclave_api::{ConsensusEnclave, TxContext, WellFormedEncryptedTx};
use mc_transaction_core::tx::TxHash;
use mc_util_grpc::ConnectionUriGrpcioChannel;
use mc_util_uri::{ConnectionUri, ConsensusPeerUri as PeerUri};
use std::{
    cmp::Ordering,
    hash::{Hash, Hasher},
    ops::Range,
    result::Result as StdResult,
    sync::Arc,
};

/// The largest number of transactions to request from a peer at a time.
pub const MAX_TXS_PER_REQUEST: usize = 10;

/// The largest response to accept from a peer, in bytes.
///
/// A malicious peer can answer any request with as much data as we accept. The
/// largest legitimate response holds `MAX_TXS_PER_REQUEST` transactions. Nodes
/// accept transactions in messages of up to 4 MiB, the default limit of a gRPC
/// server.
const MAX_RESPONSE_SIZE: usize = 64 * 1024 * 1024;
const _: () = assert!(MAX_TXS_PER_REQUEST * 4 * 1024 * 1024 < MAX_RESPONSE_SIZE);

/// The memory gRPC may use for a connection to a peer, in bytes.
///
/// gRPC compares a response with `MAX_RESPONSE_SIZE` only once it has received
/// all of it, so that limit alone does not bound the memory a peer can make us
/// use.
const CONNECTION_MEMORY_QUOTA: usize = 2 * MAX_RESPONSE_SIZE;

/// This is a PeerConnection implementation which ensures transparent
/// attestation between the local and remote enclaves.
pub struct PeerConnection<Enclave: ConsensusEnclave + Clone + Send + Sync> {
    /// The local enclave, which the remote node will be peered with.
    enclave: Enclave,

    /// When communicating with the remote enclave, this is the handshake hash /
    /// session ID / channel ID.
    channel_id: Option<PeerSession>,

    /// The local node ID
    local_node_id: NodeID,

    /// The remote node ID
    remote_responder_id: ResponderId,

    /// The remote node's URI.
    uri: PeerUri,

    /// The logger instance we will be using.
    logger: Logger,

    /// The gRPC client used to access the remote attestation API.
    attested_api_client: AttestedApiClient,

    consensus_api_client: ConsensusPeerApiClient,
    blockchain_api_client: BlockchainApiClient,
}

impl<Enclave: ConsensusEnclave + Clone + Send + Sync> PeerConnection<Enclave> {
    /// Construct a new PeerConnection, optionally with TLS enabled.
    pub fn new(
        enclave: Enclave,
        local_node_id: NodeID,
        uri: PeerUri,
        env: Arc<Environment>,
        logger: Logger,
    ) -> Self {
        let remote_responder_id = uri.responder_id().unwrap_or_else(|_| {
            panic!("Could not get responder id from uri {:?}", uri.to_string())
        });
        let host_port = uri.addr();

        let logger = logger.new(o!("mc.peers.addr" => host_port));

        let ch = ChannelBuilder::default_channel_builder(env)
            .max_receive_message_len(MAX_RESPONSE_SIZE as i32)
            .max_send_message_len(i32::MAX)
            .set_resource_quota(ResourceQuota::new(None).resize_memory(CONNECTION_MEMORY_QUOTA))
            .connect_to_uri(&uri, &logger);

        let attested_api_client = AttestedApiClient::new(ch.clone());
        let consensus_api_client = ConsensusPeerApiClient::new(ch.clone());
        let blockchain_api_client = BlockchainApiClient::new(ch);

        Self {
            enclave,
            local_node_id,
            remote_responder_id,
            uri,
            channel_id: None,
            logger,
            attested_api_client,
            consensus_api_client,
            blockchain_api_client,
        }
    }

    /// A helper method for performing an attested call and logging failures.
    fn log_attested_call<T>(
        &mut self,
        log_str: &str,
        func: impl FnOnce(&mut Self) -> StdResult<T, GrpcError>,
    ) -> StdResult<T, PeerAttestationError> {
        self.attested_call(func).map_err(|err| {
            log::debug!(
                self.logger,
                "{} failed: {:?} (is_attested={})",
                log_str,
                err,
                self.is_attested()
            );
            err
        })
    }
}

impl<Enclave: ConsensusEnclave + Clone + Send + Sync> Display for PeerConnection<Enclave> {
    fn fmt(&self, f: &mut Formatter) -> FmtResult {
        write!(f, "{}", self.uri)
    }
}

impl<Enclave: ConsensusEnclave + Clone + Send + Sync> Eq for PeerConnection<Enclave> {}

impl<Enclave: ConsensusEnclave + Clone + Send + Sync> Hash for PeerConnection<Enclave> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.uri.addr().hash(state);
    }
}

impl<Enclave: ConsensusEnclave + Clone + Send + Sync> Ord for PeerConnection<Enclave> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.uri.addr().cmp(&other.uri.addr())
    }
}

impl<Enclave: ConsensusEnclave + Clone + Send + Sync> PartialEq for PeerConnection<Enclave> {
    fn eq(&self, other: &Self) -> bool {
        self.uri.addr() == other.uri.addr()
    }
}

impl<Enclave: ConsensusEnclave + Clone + Send + Sync> PartialOrd for PeerConnection<Enclave> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<Enclave: ConsensusEnclave + Clone + Send + Sync> Connection for PeerConnection<Enclave> {
    type Uri = PeerUri;

    fn uri(&self) -> Self::Uri {
        self.uri.clone()
    }
}

impl<Enclave: ConsensusEnclave + Clone + Send + Sync> AttestedConnection
    for PeerConnection<Enclave>
{
    type Error = PeerAttestationError;

    fn is_attested(&self) -> bool {
        self.channel_id.is_some()
    }

    fn attest(&mut self) -> StdResult<EvidenceKind, Self::Error> {
        self.deattest();
        let req = self.enclave.peer_init(&self.remote_responder_id())?;
        let res = self.attested_api_client.auth(&req.into())?;
        let (peer_session, evidence) = self
            .enclave
            .peer_connect(&self.remote_responder_id(), res.into())?;
        self.channel_id = Some(peer_session);

        Ok(evidence)
    }

    fn deattest(&mut self) {
        if self.is_attested() {
            log::trace!(self.logger, "Tearing down existing attested connection.");
            self.channel_id = None;
        }
    }
}

// FIXME: refactor into a common impl shared with mc_connection::ThickClient
impl<Enclave: ConsensusEnclave + Clone + Send + Sync> BlockchainConnection
    for PeerConnection<Enclave>
{
    fn fetch_blocks(&mut self, range: Range<BlockIndex>) -> ConnectionResult<Vec<Block>> {
        trace_time!(self.logger, "PeerConnection::get_blocks");

        let request = BlocksRequest {
            offset: range.start,
            limit: u32::try_from(range.end - range.start)
                .or(Err(ConnectionError::RequestTooLarge))?,
        };

        self.log_attested_call("fetch_blocks", |this| {
            get_blocks(&this.blockchain_api_client, &request)
        })?
        .blocks
        .iter()
        .map(|proto_block| Block::try_from(proto_block).map_err(ConnectionError::from))
        .collect::<ConnectionResult<Vec<Block>>>()
    }

    fn fetch_block_ids(&mut self, range: Range<BlockIndex>) -> ConnectionResult<Vec<BlockID>> {
        trace_time!(self.logger, "PeerConnection::get_blocks");

        let request = BlocksRequest {
            offset: range.start,
            limit: u32::try_from(range.end - range.start)
                .or(Err(ConnectionError::RequestTooLarge))?,
        };

        let default_block = blockchain::BlockId::default();
        self.attested_call(|this| get_blocks(&this.blockchain_api_client, &request))?
            .blocks
            .iter()
            .map(|proto_block| {
                BlockID::try_from(proto_block.id.as_ref().unwrap_or(&default_block))
                    .map_err(ConnectionError::from)
            })
            .collect::<ConnectionResult<Vec<BlockID>>>()
    }

    fn fetch_block_height(&mut self) -> ConnectionResult<BlockIndex> {
        trace_time!(self.logger, "PeerConnection::fetch_block_height");

        Ok(self
            .log_attested_call("fetch_block_height", |this| {
                get_last_block_info(&this.blockchain_api_client)
            })?
            .index)
    }

    fn fetch_block_info(&mut self) -> ConnectionResult<BlockInfo> {
        trace_time!(self.logger, "PeerConnection::fetch_block_info");

        let block_info = self.log_attested_call("fetch_block_info", |this| {
            get_last_block_info(&this.blockchain_api_client)
        })?;
        Ok(block_info.into())
    }
}

impl<Enclave: ConsensusEnclave + Clone + Send + Sync> ConsensusConnection
    for PeerConnection<Enclave>
{
    fn remote_responder_id(&self) -> ResponderId {
        self.remote_responder_id.clone()
    }

    fn local_node_id(&self) -> NodeID {
        self.local_node_id.clone()
    }

    fn send_consensus_msg(&mut self, msg: &ConsensusMsg) -> Result<ConsensusMsgResponse> {
        let grpc_msg = GrpcConsensusMsg {
            from_responder_id: self.local_node_id.responder_id.to_string(),
            payload: msg.to_bytes()?,
        };

        let response = self.log_attested_call("send_consensus_msg", |this| {
            this.consensus_api_client.send_consensus_msg(&grpc_msg)
        })?;
        Ok(response)
    }

    fn send_propose_tx(
        &mut self,
        encrypted_tx: &WellFormedEncryptedTx,
        origin_node: &NodeID,
    ) -> Result<()> {
        if !self.is_attested() {
            self.attest()?;
        }

        let aad = mc_util_serial::serialize(&TxProposeAAD {
            origin_node: origin_node.clone(),
            relayed_by: self.local_node_id().responder_id,
        })?;

        let request = self.enclave.txs_for_peer(
            std::slice::from_ref(encrypted_tx),
            &aad,
            self.channel_id.as_ref().unwrap(),
        )?;

        self.log_attested_call("txs_for_peer", |this| {
            this.consensus_api_client.peer_tx_propose(&request.into())
        })?;

        Ok(())
    }

    fn fetch_txs(&mut self, hashes: &[TxHash]) -> Result<Vec<TxContext>> {
        if !self.is_attested() {
            self.attest()?;
        }

        let request = GrpcFetchTxsRequest {
            channel_id: self.channel_id.as_ref().unwrap().as_ref().to_vec(),
            tx_hashes: hashes.iter().map(|tx| tx.to_vec()).collect(),
        };

        let response = self.log_attested_call("get_txs", |this| {
            get_txs(&this.consensus_api_client, &request)
        })?;
        match response.payload {
            Some(Payload::TxHashesNotInCache(not_in_cache)) => {
                let tx_hashes = not_in_cache
                    .tx_hashes
                    .iter()
                    .map(|tx_hash_bytes| {
                        TxHash::try_from(&tx_hash_bytes[..])
                            .map_err(|_| Error::Conversion(ConversionError::ArrayCastError))
                    })
                    .collect::<StdResult<Vec<TxHash>, _>>()?;
                Err(Error::TxHashesNotInCache(tx_hashes))
            }
            Some(Payload::Success(message)) => Ok(self.enclave.peer_tx_propose(message.into())?),
            _ => Err(Error::NotFound),
        }
    }

    fn fetch_latest_msg(&mut self) -> Result<Option<ConsensusMsg>> {
        let response = self.log_attested_call("get_latest_msg", |this| {
            this.consensus_api_client.get_latest_msg(&())
        })?;
        if response.payload.is_empty() {
            Ok(None)
        } else {
            Ok(Some(ConsensusMsg::from_bytes(&response.payload)?))
        }
    }
}
