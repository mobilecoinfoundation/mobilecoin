// Copyright (c) 2018-2022 The MobileCoin Foundation

//! Peer-to-Peer Networking with SGX.

use crate::{
    auth::{PeerAuthToken, PEER_AUTH_HEADER},
    consensus_msg::{ConsensusMsg, TxProposeAAD},
    error::{Error, PeerAttestationError, Result},
    traits::ConsensusConnection,
};
use core::fmt::{Display, Formatter, Result as FmtResult};
use grpcio::{CallOption, ChannelBuilder, Environment, Error as GrpcError, MetadataBuilder};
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
use mc_crypto_keys::Ed25519Pair;
use mc_transaction_core::tx::TxHash;
use mc_util_grpc::ConnectionUriGrpcioChannel;
use mc_util_serial::{deserialize, serialize};
use mc_util_uri::{ConnectionUri, ConsensusPeerUri as PeerUri};
use std::{
    cmp::Ordering,
    hash::{Hash, Hasher},
    ops::Range,
    result::Result as StdResult,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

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

    /// The local node's message signing key, which signs the peer
    /// authentication token sent with each call.
    msg_signer_key: Arc<Ed25519Pair>,

    /// The chain ID of the network the local node is part of.
    chain_id: String,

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
    ///
    /// # Arguments
    /// * `enclave` - The local enclave.
    /// * `local_node_id` - The local node's ID.
    /// * `msg_signer_key` - The local node's message signing key, the private
    ///   half of the key in `local_node_id`.
    /// * `chain_id` - The chain ID of the network the local node is part of.
    /// * `uri` - The remote node's URI.
    /// * `env` - The gRPC environment to connect with.
    /// * `logger` - Logger.
    pub fn new(
        enclave: Enclave,
        local_node_id: NodeID,
        msg_signer_key: Arc<Ed25519Pair>,
        chain_id: String,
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
            .max_receive_message_len(i32::MAX)
            .max_send_message_len(i32::MAX)
            .connect_to_uri(&uri, &logger);

        let attested_api_client = AttestedApiClient::new(ch.clone());
        let consensus_api_client = ConsensusPeerApiClient::new(ch.clone());
        let blockchain_api_client = BlockchainApiClient::new(ch);

        Self {
            enclave,
            local_node_id,
            msg_signer_key,
            chain_id,
            remote_responder_id,
            uri,
            channel_id: None,
            logger,
            attested_api_client,
            consensus_api_client,
            blockchain_api_client,
        }
    }

    /// The options for a call to the remote node: a header with a newly made
    /// peer authentication token, which tells the remote node that the call
    /// comes from us.
    fn call_option(&self) -> StdResult<CallOption, GrpcError> {
        let invalid_metadata = |err: &dyn Display| {
            GrpcError::InvalidMetadata(format!("Could not make {PEER_AUTH_HEADER} header: {err}"))
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|err| invalid_metadata(&err))?;
        let token = PeerAuthToken::sign(
            &self.msg_signer_key,
            &self.chain_id,
            &self.local_node_id.responder_id,
            &self.remote_responder_id,
            now,
        )
        .map_err(|err| invalid_metadata(&err))?;

        let mut metadata_builder = MetadataBuilder::new();
        metadata_builder.add_str(PEER_AUTH_HEADER, &token.to_string())?;
        Ok(CallOption::default().headers(metadata_builder.build()))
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
        let res = self
            .attested_api_client
            .auth_opt(&req.into(), self.call_option()?)?;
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
            this.blockchain_api_client
                .get_blocks_opt(&request, this.call_option()?)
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
        self.attested_call(|this| {
            this.blockchain_api_client
                .get_blocks_opt(&request, this.call_option()?)
        })?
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
                this.blockchain_api_client
                    .get_last_block_info_opt(&(), this.call_option()?)
            })?
            .index)
    }

    fn fetch_block_info(&mut self) -> ConnectionResult<BlockInfo> {
        trace_time!(self.logger, "PeerConnection::fetch_block_info");

        let block_info = self.log_attested_call("fetch_block_info", |this| {
            this.blockchain_api_client
                .get_last_block_info_opt(&(), this.call_option()?)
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
            payload: serialize(&msg)?,
        };

        let response = self.log_attested_call("send_consensus_msg", |this| {
            this.consensus_api_client
                .send_consensus_msg_opt(&grpc_msg, this.call_option()?)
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
            this.consensus_api_client
                .peer_tx_propose_opt(&request.into(), this.call_option()?)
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
            this.consensus_api_client
                .get_txs_opt(&request, this.call_option()?)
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
            this.consensus_api_client
                .get_latest_msg_opt(&(), this.call_option()?)
        })?;
        if response.payload.is_empty() {
            Ok(None)
        } else {
            let msg = deserialize::<ConsensusMsg>(response.payload.as_slice())?;

            Ok(Some(msg))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use grpcio::{RpcContext, ServerBuilder, ServerCredentials, UnarySink};
    use mc_attest_api::attest::{create_attested_api, AttestedApi, AuthMessage, Message};
    use mc_common::logger::test_with_logger;
    use mc_consensus_api::{
        consensus_common::{
            create_blockchain_api, BlockchainApi, BlocksResponse, LastBlockInfoResponse,
            ProposeTxResponse,
        },
        consensus_peer::{
            create_consensus_peer_api, ConsensusPeerApi, GetLatestMsgResponse, GetTxsResponse,
        },
    };
    use mc_consensus_enclave_mock::ConsensusServiceMockEnclave;
    use mc_consensus_scp::{
        msg::{NominatePayload, Topic},
        Msg, QuorumSet,
    };
    use mc_ledger_db::test_utils::get_mock_ledger;
    use mc_peers_test_utils::test_node_id_and_signer;
    use mc_util_grpc::send_result;
    use std::{str::FromStr, sync::Mutex, time::Duration};

    const CHAIN_ID: &str = "test";

    /// Stands in for a remote node. It answers every call with an empty
    /// response, and records the method and the peer authentication header of
    /// each call it gets.
    #[derive(Clone)]
    struct RecordingPeer {
        calls: Arc<Mutex<Vec<(String, Option<String>)>>>,
        logger: Logger,
    }

    impl RecordingPeer {
        fn respond<T: Default>(&self, ctx: RpcContext, sink: UnarySink<T>) {
            let method = String::from_utf8(ctx.method().to_vec()).unwrap();
            let header = ctx
                .request_headers()
                .iter()
                .find(|(name, _value)| *name == PEER_AUTH_HEADER)
                .map(|(_name, value)| String::from_utf8(value.to_vec()).unwrap());
            self.calls.lock().unwrap().push((method, header));

            send_result(ctx, sink, Ok(T::default()), &self.logger)
        }
    }

    impl AttestedApi for RecordingPeer {
        fn auth(&mut self, ctx: RpcContext, _req: AuthMessage, sink: UnarySink<AuthMessage>) {
            self.respond(ctx, sink)
        }
    }

    impl BlockchainApi for RecordingPeer {
        fn get_last_block_info(
            &mut self,
            ctx: RpcContext,
            _req: (),
            sink: UnarySink<LastBlockInfoResponse>,
        ) {
            self.respond(ctx, sink)
        }

        fn get_blocks(
            &mut self,
            ctx: RpcContext,
            _req: BlocksRequest,
            sink: UnarySink<BlocksResponse>,
        ) {
            self.respond(ctx, sink)
        }
    }

    impl ConsensusPeerApi for RecordingPeer {
        fn peer_tx_propose(
            &mut self,
            ctx: RpcContext,
            _req: Message,
            sink: UnarySink<ProposeTxResponse>,
        ) {
            self.respond(ctx, sink)
        }

        fn send_consensus_msg(
            &mut self,
            ctx: RpcContext,
            _req: GrpcConsensusMsg,
            sink: UnarySink<ConsensusMsgResponse>,
        ) {
            self.respond(ctx, sink)
        }

        fn get_latest_msg(
            &mut self,
            ctx: RpcContext,
            _req: (),
            sink: UnarySink<GetLatestMsgResponse>,
        ) {
            self.respond(ctx, sink)
        }

        fn get_txs(
            &mut self,
            ctx: RpcContext,
            _req: GrpcFetchTxsRequest,
            sink: UnarySink<GetTxsResponse>,
        ) {
            self.respond(ctx, sink)
        }
    }

    #[test_with_logger]
    // Every call to a peer carries a token the peer can verify.
    fn every_call_carries_a_peer_auth_token(logger: Logger) {
        let peer = RecordingPeer {
            calls: Default::default(),
            logger: logger.clone(),
        };
        let env = Arc::new(Environment::new(1));
        let mut server = ServerBuilder::new(env.clone())
            .register_service(create_attested_api(peer.clone()))
            .register_service(create_blockchain_api(peer.clone()))
            .register_service(create_consensus_peer_api(peer.clone()))
            .build()
            .unwrap();
        let port = server
            .add_listening_port("127.0.0.1:0", ServerCredentials::insecure())
            .unwrap();
        server.start();

        let (local_node_id, signer) = test_node_id_and_signer(1);
        let signer = Arc::new(signer);
        let uri = PeerUri::from_str(&format!("insecure-mcp://127.0.0.1:{port}/")).unwrap();
        let remote_responder_id = uri.responder_id().unwrap();
        let mut conn = PeerConnection::new(
            ConsensusServiceMockEnclave::default(),
            local_node_id.clone(),
            signer.clone(),
            CHAIN_ID.to_string(),
            uri,
            env,
            logger,
        );

        let consensus_msg = ConsensusMsg::from_scp_msg(
            &get_mock_ledger(1),
            Msg::new(
                local_node_id.clone(),
                QuorumSet::empty(),
                1,
                Topic::Nominate(NominatePayload {
                    X: Default::default(),
                    Y: Default::default(),
                }),
            ),
            &signer,
        )
        .unwrap();

        // The first call attests to the peer before doing anything else.
        conn.fetch_blocks(0..1).unwrap();
        conn.fetch_block_ids(0..1).unwrap();
        conn.fetch_block_height().unwrap();
        conn.fetch_block_info().unwrap();
        conn.send_consensus_msg(&consensus_msg).unwrap();
        conn.send_propose_tx(&WellFormedEncryptedTx::default(), &local_node_id)
            .unwrap();
        // The call is made, and the empty response holds no transactions.
        assert!(matches!(conn.fetch_txs(&[]), Err(Error::NotFound)));
        conn.fetch_latest_msg().unwrap();

        let calls = peer.calls.lock().unwrap().clone();
        let methods: Vec<&str> = calls.iter().map(|(method, _)| method.as_str()).collect();
        assert_eq!(
            methods,
            [
                "/attest.AttestedApi/Auth",
                "/consensus_common.BlockchainAPI/GetBlocks",
                "/consensus_common.BlockchainAPI/GetBlocks",
                "/consensus_common.BlockchainAPI/GetLastBlockInfo",
                "/consensus_common.BlockchainAPI/GetLastBlockInfo",
                "/consensus_peer.ConsensusPeerAPI/SendConsensusMsg",
                "/consensus_peer.ConsensusPeerAPI/PeerTxPropose",
                "/consensus_peer.ConsensusPeerAPI/GetTxs",
                "/consensus_peer.ConsensusPeerAPI/GetLatestMsg",
            ]
        );

        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        for (method, header) in calls {
            let header = header.unwrap_or_else(|| panic!("no token sent with {method}"));
            let token = PeerAuthToken::from_str(&header).unwrap();
            assert_eq!(token.sender(), &local_node_id.responder_id, "{method}");
            assert_eq!(
                token.verify(
                    &local_node_id.public_key,
                    CHAIN_ID,
                    &remote_responder_id,
                    now,
                    Duration::from_secs(60),
                ),
                Ok(()),
                "{method}"
            );
        }
    }
}
