// Copyright (c) 2018-2022 The MobileCoin Foundation

//! Configuration error data type

use crate::signer_identity::Error as SignerIdentityError;
use displaydoc::Display;
use mc_common::ResponderId;
use mc_consensus_enclave_api::GovernorsMapError;
use mc_crypto_keys::SignatureError;
use mc_transaction_core::{FeeMapError, TokenId};
use mc_util_uri::UriConversionError;
use serde_json::Error as JsonError;
use std::io::Error as IoError;
use toml::de::Error as TomlError;

/// Configuration error data type
#[derive(Debug, Display)]
pub enum Error {
    /// Missing minimum fee for token id {0}
    MissingMinimumFee(TokenId),

    /// Fee {0} for token id {1} is out of bounds
    FeeOutOfBounds(u64, TokenId),

    /// allow_any_fee cannot be used for token id {0}
    AllowAnyFeeNotAllowed(TokenId),

    /// Mint configuration is not allowed for token id {0}
    MintConfigNotAllowed(TokenId),

    /// Invalid signer set for token id {0}: {1}
    InvalidSignerSet(TokenId, SignerIdentityError),

    /// Cannot figure out file extension
    PathExtension,

    /// Unrecognized file extension {0}
    UnrecognizedExtension(String),

    /// Duplicate token configuration
    DuplicateTokenConfig,

    /// Missing MOB token configuration
    MissingMobConfig,

    /// Missing minimum fee for token id {0}
    MissingMininumFee(TokenId),

    /// Fee map: {0}
    FeeMap(FeeMapError),

    /// Governors map: {0}
    GovernorsMap(GovernorsMapError),

    /// JSON: {0}
    Json(JsonError),

    /// TOML: {0}
    Toml(TomlError),

    /// IO: {0}
    Io(IoError),

    /// URI conversion of {0}: {1}
    UriConversion(String, UriConversionError),

    /// Duplicate responder id in network configuration: {0}
    DuplicateResponderId(ResponderId),

    /// The network configuration lists {0}, which is our peer responder id,
    /// with a consensus-msg-key that is not our message signing key
    LocalNodeKeyMismatch(ResponderId),

    /// The network configuration lists our message signing key under {0},
    /// which is not our peer responder id
    LocalNodeResponderIdMismatch(ResponderId),

    /// Invalid quorum set in network configuration: a threshold is larger than
    /// the number of members in its set
    InvalidQuorumSet,

    /// Missing tx_source_urls
    MissingTxSourceUrls,

    /// Network configuration has no `version` field: this version requires the
    /// version {0} format, see the consensus service README for how to migrate
    MissingNetworkConfigVersion(u32),

    /// Unsupported network configuration version {0}: this version requires the
    /// version {1} format, see the consensus service README for how to migrate
    UnsupportedNetworkConfigVersion(u32, u32),

    /// tx_source_urls contains an entry for {0}, which is not one of the
    /// configured broadcast_peers or known_peers
    UnknownTxSourcePeer(ResponderId),

    /// Missing governors_signature configuration key
    MissingGovernorsSignature,

    /// Signature error: {0}
    Signature(SignatureError),
}

impl From<IoError> for Error {
    fn from(src: IoError) -> Self {
        Self::Io(src)
    }
}

impl From<FeeMapError> for Error {
    fn from(src: FeeMapError) -> Self {
        Self::FeeMap(src)
    }
}

impl From<GovernorsMapError> for Error {
    fn from(src: GovernorsMapError) -> Self {
        Self::GovernorsMap(src)
    }
}

impl From<JsonError> for Error {
    fn from(src: JsonError) -> Self {
        Self::Json(src)
    }
}

impl From<TomlError> for Error {
    fn from(src: TomlError) -> Self {
        Self::Toml(src)
    }
}

impl From<SignatureError> for Error {
    fn from(src: SignatureError) -> Self {
        Self::Signature(src)
    }
}

impl std::error::Error for Error {}
