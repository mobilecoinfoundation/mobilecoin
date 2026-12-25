// Copyright (c) 2018-2026 The MobileCoin Foundation

//! gRPC calls that refuse an oversized list before decoding it.
//!
//! An empty block takes 2 bytes to send but 144 bytes once decoded, so a
//! malicious peer can turn a response of an acceptable size into gigabytes. Use
//! these calls instead of the generated ones.
//!
//! Other responses contain no lists or maps, so they do not need this.

use crate::MAX_TXS_PER_REQUEST;
use grpcio::{CallOption, Client, Error, MessageReader, Method, Result};
use mc_attest_api::attest;
use mc_consensus_api::{
    consensus_common::{
        BlockchainApiClient, BlocksRequest, BlocksResponse, LastBlockInfoResponse, GET_BLOCKS,
        GET_LAST_BLOCK_INFO,
    },
    consensus_peer::{
        get_txs_response::Payload, ConsensusPeerApiClient, GetTxsRequest, GetTxsResponse,
        TxHashesNotInCache, GET_TXS,
    },
};
use mc_transaction_core::tx::TX_HASH_LEN;
use prost::{
    bytes::{Buf, Bytes},
    Message, Oneof,
};

/// The largest response to accept about blocks, in bytes. Nodes return at most
/// 2000 blocks at a time, which take less than half of this.
const MAX_BLOCKCHAIN_RESPONSE_SIZE: usize = 1024 * 1024;

/// The largest list of missing transactions to accept, in bytes. Each hash also
/// takes 2 bytes of encoding.
const MAX_TX_HASHES_SIZE: usize = 1024;
const _: () = assert!(MAX_TXS_PER_REQUEST * (TX_HASH_LEN + 2) <= MAX_TX_HASHES_SIZE);

pub fn get_last_block_info(client: &BlockchainApiClient) -> Result<LastBlockInfoResponse> {
    unary_call(
        &client.client,
        GET_LAST_BLOCK_INFO,
        &(),
        decode_blockchain_response,
    )
}

pub fn get_blocks(client: &BlockchainApiClient, request: &BlocksRequest) -> Result<BlocksResponse> {
    unary_call(
        &client.client,
        GET_BLOCKS,
        request,
        decode_blockchain_response,
    )
}

pub fn get_txs(client: &ConsensusPeerApiClient, request: &GetTxsRequest) -> Result<GetTxsResponse> {
    unary_call(&client.client, GET_TXS, request, decode_get_txs_response)
}

/// Calls `method`, but decodes the response with `decode`.
fn unary_call<Req, Resp: Unpin>(
    client: &Client,
    mut method: Method<Req, Resp>,
    request: &Req,
    decode: fn(MessageReader) -> Result<Resp>,
) -> Result<Resp> {
    method.resp_mar.de = decode;
    client.unary_call(&method, request, CallOption::default())
}

fn decode_blockchain_response<M: Message + Default>(reader: impl Buf) -> Result<M> {
    check_size(reader.remaining(), MAX_BLOCKCHAIN_RESPONSE_SIZE)?;
    Ok(M::decode(reader)?)
}

/// The encoding of a [GetTxsResponse], with the list of hashes left encoded.
#[derive(Message)]
struct EncodedGetTxsResponse {
    #[prost(oneof = "EncodedPayload", tags = "1, 2")]
    payload: Option<EncodedPayload>,
}

#[derive(Oneof)]
enum EncodedPayload {
    #[prost(message, tag = "1")]
    Success(attest::Message),
    #[prost(bytes = "bytes", tag = "2")]
    TxHashesNotInCache(Bytes),
}

fn decode_get_txs_response(reader: impl Buf) -> Result<GetTxsResponse> {
    let payload = match EncodedGetTxsResponse::decode(reader)?.payload {
        Some(EncodedPayload::Success(message)) => Some(Payload::Success(message)),
        Some(EncodedPayload::TxHashesNotInCache(tx_hashes)) => {
            check_size(tx_hashes.len(), MAX_TX_HASHES_SIZE)?;
            let tx_hashes = TxHashesNotInCache::decode(tx_hashes)?;
            Some(Payload::TxHashesNotInCache(tx_hashes))
        }
        None => None,
    };
    Ok(GetTxsResponse { payload })
}

fn check_size(size: usize, max: usize) -> Result<()> {
    if size > max {
        return Err(Error::Codec(
            format!("Response from peer is too large: {size} > {max} bytes").into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use assert_matches::assert_matches;
    use mc_consensus_api::{
        blockchain::{Block, BlockContentsHash, BlockId},
        external::{Range, TxOutMembershipElement, TxOutMembershipHash},
    };

    #[test]
    fn test_decode_blockchain_response_limits_size() {
        let hash = vec![0xff; 32];
        let block = Block {
            id: Some(BlockId { data: hash.clone() }),
            version: u32::MAX,
            parent_id: Some(BlockId { data: hash.clone() }),
            index: u64::MAX,
            cumulative_txo_count: u64::MAX,
            root_element: Some(TxOutMembershipElement {
                range: Some(Range {
                    from: u64::MAX,
                    to: u64::MAX,
                }),
                hash: Some(TxOutMembershipHash { data: hash.clone() }),
            }),
            contents_hash: Some(BlockContentsHash { data: hash }),
        };
        let response = BlocksResponse {
            blocks: vec![block; 2000],
        };
        let bytes = response.encode_to_vec();
        assert!(bytes.len() < MAX_BLOCKCHAIN_RESPONSE_SIZE / 2);
        let decoded: BlocksResponse = decode_blockchain_response(&bytes[..]).unwrap();
        assert_eq!(decoded, response);

        let bytes = vec![0; MAX_BLOCKCHAIN_RESPONSE_SIZE + 1];
        assert_matches!(
            decode_blockchain_response::<BlocksResponse>(&bytes[..]),
            Err(Error::Codec(_))
        );
    }

    #[test]
    fn test_decode_get_txs_response_limits_tx_hashes() {
        let not_in_cache = |tx_hashes| GetTxsResponse {
            payload: Some(Payload::TxHashesNotInCache(TxHashesNotInCache {
                tx_hashes,
            })),
        };
        let success = GetTxsResponse {
            payload: Some(Payload::Success(attest::Message {
                aad: vec![1; 10],
                channel_id: vec![2; 32],
                data: vec![3; 2 * MAX_TX_HASHES_SIZE],
            })),
        };
        for response in [
            success,
            not_in_cache(vec![vec![4; TX_HASH_LEN]; MAX_TXS_PER_REQUEST]),
            GetTxsResponse { payload: None },
        ] {
            // A new kind of response must also be added to `EncodedGetTxsResponse`.
            match &response.payload {
                Some(Payload::Success(_) | Payload::TxHashesNotInCache(_)) | None => {}
            }
            let bytes = response.encode_to_vec();
            assert_eq!(decode_get_txs_response(&bytes[..]).unwrap(), response);
        }

        let bytes = not_in_cache(vec![vec![]; MAX_TX_HASHES_SIZE]).encode_to_vec();
        assert_matches!(decode_get_txs_response(&bytes[..]), Err(Error::Codec(_)));
    }

    #[test]
    fn test_decode_get_txs_response_keeps_last_payload() {
        let not_in_cache = GetTxsResponse {
            payload: Some(Payload::TxHashesNotInCache(TxHashesNotInCache {
                tx_hashes: vec![vec![1; TX_HASH_LEN]],
            })),
        };
        let success = GetTxsResponse {
            payload: Some(Payload::Success(attest::Message {
                data: vec![2; 10],
                ..Default::default()
            })),
        };
        for (first, last) in [(&not_in_cache, &success), (&success, &not_in_cache)] {
            let bytes = [first.encode_to_vec(), last.encode_to_vec()].concat();
            assert_eq!(&decode_get_txs_response(&bytes[..]).unwrap(), last);
        }
    }
}
