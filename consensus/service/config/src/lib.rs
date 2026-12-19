// Copyright (c) 2018-2022 The MobileCoin Foundation

//! Configuration parameters for the Consensus Service application.
#![deny(missing_docs)]

mod error;
mod network;
mod peer_auth;
mod signer_identity;
mod tokens;

pub use crate::{
    error::Error,
    network::{NetworkConfig, NETWORK_CONFIG_VERSION},
    peer_auth::PeerAuthMode,
    signer_identity::{Error as SignerIdentityError, SignerIdentity, SignerIdentityMap},
    tokens::TokensConfig,
};

use base64::{engine::general_purpose::STANDARD as BASE64_ENGINE, Engine};
use clap::Parser;
use mc_common::{NodeID, ResponderId};
use mc_crypto_keys::{DistinguishedEncoding, Ed25519Pair, Ed25519Private};
use mc_transaction_core::BlockVersion;
use mc_util_parse::parse_duration_in_seconds;
use mc_util_uri::{AdminUri, ConsensusClientUri as ClientUri, ConsensusPeerUri as PeerUri};
use std::{fmt::Debug, path::PathBuf, str::FromStr, sync::Arc, time::Duration};

/// Configuration parameters for the Consensus Service application.
#[derive(Clone, Debug, Parser)]
#[clap(
    name = "consensus_service",
    about = "The MobileCoin Consensus Service.",
    version
)]
pub struct Config {
    /// The chain id of the network we are a part of
    #[clap(long, env = "MC_CHAIN_ID")]
    pub chain_id: String,

    /// Peer Responder ID
    ///
    /// This ID needs to match the host:port remote peers use when connecting to
    /// this node. This node is uniquely identified in the network by this
    /// ID as well as the public key derived from the msg-signer-key.
    #[clap(long, env = "MC_PEER_RESPONDER_ID")]
    pub peer_responder_id: ResponderId,

    /// The ID with which to respond to client attestation requests.
    #[clap(long, env = "MC_CLIENT_RESPONDER_ID")]
    pub client_responder_id: ResponderId,

    /// The keypair with which to sign consensus messages.
    ///
    /// The value provided via config is the keypair derived from the input
    /// base64 DER-encoded private key.
    // FIXME: MC-973, get Ed25519 Pair from PEM
    #[clap(long, value_parser = keypair_from_base64, env = "MC_MSG_SIGNER_KEY")]
    pub msg_signer_key: Arc<Ed25519Pair>,

    /// The location for the network.toml/json configuration file.
    ///
    /// The file must be in the version 2 format (see `NETWORK_CONFIG_VERSION`).
    #[clap(long = "network", env = "MC_NETWORK")]
    pub network_path: PathBuf,

    /// The location on which to listen for peer traffic.
    ///
    /// The local node id is derived from the peer_listen_uri.
    #[clap(
        long,
        default_value = "insecure-mcp://0.0.0.0:8080/",
        env = "MC_PEER_LISTEN_URI"
    )]
    pub peer_listen_uri: PeerUri,

    /// Client listening URI.
    #[clap(
        long,
        default_value = "insecure-mc://0.0.0.0:3223/",
        env = "MC_CLIENT_LISTEN_URI"
    )]
    pub client_listen_uri: ClientUri,

    /// Optional admin listening URI.
    #[clap(long, env = "MC_ADMIN_LISTEN_URI")]
    pub admin_listen_uri: Option<AdminUri>,

    /// The location to write the externalized blocks for the ledger.
    #[clap(long, env = "MC_LEDGER_PATH")]
    pub ledger_path: PathBuf,

    /// The location from which to load the origin block.
    #[clap(long, env = "MC_ORIGIN_BLOCK_PATH")]
    pub origin_block_path: Option<PathBuf>,

    /// SCP debug output.
    #[clap(long, env = "MC_SCP_DEBUG_DUMP")]
    pub scp_debug_dump: Option<PathBuf>,

    /// Path to the sealed block signing key
    #[clap(long, env = "MC_SEALED_BLOCK_SIGNING_KEY")]
    pub sealed_block_signing_key: PathBuf,

    /// Enables authenticating client requests using Authorization tokens using
    /// the provided hex-encoded 32 bytes shared secret.
    #[clap(long, value_parser = mc_util_parse::parse_hex::<[u8; 32]>, env = "MC_CLIENT_AUTH_TOKEN_SECRET")]
    pub client_auth_token_secret: Option<[u8; 32]>,

    /// Maximal client authentication token lifetime, in seconds (only relevant
    /// when --client-auth-token-secret is used. Defaults to 86400 - 24
    /// hours).
    #[clap(long, default_value = "86400", value_parser = parse_duration_in_seconds, env = "MC_CLIENT_AUTH_TOKEN_MAX_LIFETIME")]
    pub client_auth_token_max_lifetime: Duration,

    /// The location for the network.toml/json configuration file.
    #[clap(long = "tokens", env = "MC_TOKENS")]
    pub tokens_path: Option<PathBuf>,

    /// The configured block version
    #[clap(long, default_value = "0", value_parser = parse_block_version, env = "MC_BLOCK_VERSION")]
    pub block_version: BlockVersion,

    /// Maximum number of client session tracking structures to retain in
    /// a least-recently-used cache.
    ///
    /// MAX_CLIENT_SESSIONS in crypto/ake/enclave/src/lib.rs controls what is,
    /// effectively, the same session-tracking data on the unsecure side that
    /// this variable controls in the enclave.
    /// If MAX_CLIENT_SESSIONS changes, please change the default on this
    /// config setting to match.
    #[clap(long, default_value = "10000", env = "MC_CLIENT_TRACKING_CAPACITY")]
    pub client_tracking_capacity: usize,

    /// What to do with the peer authentication tokens of the calls other
    /// nodes make to our peer port.
    #[clap(long, value_enum, default_value_t = PeerAuthMode::Log, env = "MC_PEER_AUTH")]
    pub peer_auth: PeerAuthMode,

    /// How far the time a peer authentication token was made at may be from
    /// our time, in either direction, in seconds.
    #[clap(long, default_value = "300", value_parser = parse_duration_in_seconds, env = "MC_PEER_AUTH_MAX_CLOCK_SKEW")]
    pub peer_auth_max_clock_skew: Duration,
}

impl Config {
    /// Get NodeID for this consensus validator.
    pub fn node_id(&self) -> NodeID {
        NodeID {
            responder_id: self.peer_responder_id.clone(),
            public_key: self.msg_signer_key.public_key(),
        }
    }

    /// Get the network configuration by loading the network.toml/json file.
    /// This will panic if the configuration is invalid.
    pub fn network(&self) -> NetworkConfig {
        NetworkConfig::load_from_path(&self.network_path, &self.node_id()).unwrap_or_else(|err| {
            panic!(
                "Failed loading network configuration from {:?}: {err}",
                self.network_path,
            )
        })
    }

    /// Get the tokens configuration from a file, if provided, or the default
    /// configuration.
    pub fn tokens(&self) -> TokensConfig {
        if let Some(tokens_path) = &self.tokens_path {
            TokensConfig::load_from_path(tokens_path).unwrap_or_else(|_| {
                panic!("failed loading tokens configuration from {tokens_path:?}")
            })
        } else {
            TokensConfig::default()
        }
    }
}

/// Decodes an Ed25519 private key.
///
/// # Arguments
/// * `private_key` - A DER formatted, Base64 encoded Ed25519 private key.
fn keypair_from_base64(private_key: &str) -> Result<Arc<Ed25519Pair>, String> {
    let privkey_bytes = BASE64_ENGINE
        .decode(private_key)
        .map_err(|err| format!("Could not decode private key from base64 {err:?}"))?;

    let secret_key = Ed25519Private::try_from_der(privkey_bytes.as_slice())
        .map_err(|err| format!("Could not get Ed25519Private from der {err:?}"))?;
    Ok(Arc::new(Ed25519Pair::from(secret_key)))
}

/// Helper for parsing a BlockVersion
fn parse_block_version(s: &str) -> Result<BlockVersion, String> {
    // FromStr for BlockVersion uses BlockVersionError, which is not easily
    // convertible to dyn StdError, so use String (which is convertible).
    BlockVersion::from_str(s).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mc_transaction_core::{tokens::Mob, FeeMap, Token};

    #[test]
    fn test_local_uris_with_pubkey() {
        let config = Config {
            chain_id: "local".to_string(),
            peer_responder_id: ResponderId::from_str("localhost:8081").unwrap(),
            client_responder_id: ResponderId::from_str("localhost:3223").unwrap(),
            msg_signer_key: keypair_from_base64(
                "MC4CAQAwBQYDK2VwBCIEIC50QXQll2Y9qxztvmsUgcBBIxkmk7EQjxzQTa926bKo",
            )
            .unwrap(),
            network_path: PathBuf::from("network.toml"),
            peer_listen_uri: PeerUri::from_str("insecure-mcp://0.0.0.0:8081/").unwrap(),
            client_listen_uri: ClientUri::from_str("insecure-mc://0.0.0.0:3223/").unwrap(),
            admin_listen_uri: Some(AdminUri::from_str("insecure-mca://0.0.0.0:9090/").unwrap()),
            ledger_path: PathBuf::default(),
            scp_debug_dump: None,
            origin_block_path: None,
            sealed_block_signing_key: PathBuf::default(),
            client_auth_token_secret: None,
            client_auth_token_max_lifetime: Duration::from_secs(60),
            tokens_path: None,
            block_version: BlockVersion::ZERO,
            client_tracking_capacity: 4096,
            peer_auth: PeerAuthMode::Log,
            peer_auth_max_clock_skew: Duration::from_secs(300),
        };

        assert_eq!(
            config.node_id(),
            NodeID {
                responder_id: ResponderId::from_str("localhost:8081").unwrap(),
                public_key: keypair_from_base64(
                    "MC4CAQAwBQYDK2VwBCIEIC50QXQll2Y9qxztvmsUgcBBIxkmk7EQjxzQTa926bKo",
                )
                .unwrap()
                .public_key(),
            }
        );
        assert_eq!(
            config.client_responder_id,
            ResponderId::from_str("localhost:3223").unwrap(),
        );
        assert_eq!(
            config.peer_responder_id,
            ResponderId::from_str("localhost:8081").unwrap(),
        );
        assert_eq!(
            config.client_listen_uri,
            ClientUri::from_str("insecure-mc://0.0.0.0:3223/").unwrap()
        );
        assert_eq!(
            config.peer_listen_uri,
            PeerUri::from_str("insecure-mcp://0.0.0.0:8081/").unwrap()
        );
        assert_eq!(
            config.admin_listen_uri,
            Some(AdminUri::from_str("insecure-mca://0.0.0.0:9090/").unwrap())
        );

        // Empty tokens path should result with a single token being configured.
        let tokens = config.tokens();
        assert_eq!(tokens.tokens().len(), 1);
        assert_eq!(tokens.tokens()[0].token_id(), Mob::ID);
        assert_eq!(
            tokens.tokens()[0].minimum_fee_or_default(),
            Some(Mob::MINIMUM_FEE)
        );
        assert_eq!(tokens.fee_map().unwrap(), FeeMap::default());
    }

    #[test]
    fn test_deployed_uris_with_pubkey() {
        let config = Config {
            chain_id: "local".to_string(),
            peer_responder_id: ResponderId::from_str("peer1.NETWORKNAME.mobilecoin.com:443").unwrap(),
            client_responder_id: ResponderId::from_str("node1.NETWORKNAME.mobilecoin.com:443").unwrap(),
            msg_signer_key: keypair_from_base64(
                "MC4CAQAwBQYDK2VwBCIEIC50QXQll2Y9qxztvmsUgcBBIxkmk7EQjxzQTa926bKo",
            ) .unwrap(),
            network_path: PathBuf::from("network.toml"),
            peer_listen_uri: PeerUri::from_str("mcp://0.0.0.0:8443/?tls-chain=./public/attest/test_certs/selfsigned_mobilecoin.crt&tls-key=./public/attest/test_certs/selfsigned_mobilecoin.key").unwrap(),
            client_listen_uri: ClientUri::from_str("insecure-mc://0.0.0.0:3223/").unwrap(),
            admin_listen_uri: Some(AdminUri::from_str("insecure-mca://0.0.0.0:9090/").unwrap()),
            ledger_path: PathBuf::default(),
            scp_debug_dump: None,
            origin_block_path: None,
            sealed_block_signing_key: PathBuf::default(),
            client_auth_token_secret: None,
            client_auth_token_max_lifetime: Duration::from_secs(60),
            tokens_path: None,
            block_version: BlockVersion::ZERO,
            client_tracking_capacity: 4096,
            peer_auth: PeerAuthMode::Log,
            peer_auth_max_clock_skew: Duration::from_secs(300),
        };

        assert_eq!(
            config.node_id(),
            NodeID {
                responder_id: ResponderId::from_str("peer1.NETWORKNAME.mobilecoin.com:443")
                    .unwrap(),
                public_key: keypair_from_base64(
                    "MC4CAQAwBQYDK2VwBCIEIC50QXQll2Y9qxztvmsUgcBBIxkmk7EQjxzQTa926bKo",
                )
                .unwrap()
                .public_key(),
            }
        );
        assert_eq!(
            config.client_responder_id,
            ResponderId::from_str("node1.NETWORKNAME.mobilecoin.com:443").unwrap(),
        );
        assert_eq!(
            config.peer_responder_id,
            ResponderId::from_str("peer1.NETWORKNAME.mobilecoin.com:443").unwrap(),
        );
        assert_eq!(
            config.admin_listen_uri,
            Some(AdminUri::from_str("insecure-mca://0.0.0.0:9090/").unwrap())
        );
        assert_eq!(
            config.client_listen_uri,
            ClientUri::from_str("insecure-mc://0.0.0.0:3223/").unwrap()
        );
        assert_eq!(
            config.peer_listen_uri,
            PeerUri::from_str("mcp://0.0.0.0:8443/?tls-chain=./public/attest/test_certs/selfsigned_mobilecoin.crt&tls-key=./public/attest/test_certs/selfsigned_mobilecoin.key").unwrap()
        );
    }

    #[test]
    fn test_peer_auth_settings() {
        let parse = |peer_auth_args: &[&str]| {
            let required_args = [
                "consensus_service",
                "--chain-id=local",
                "--peer-responder-id=localhost:8081",
                "--client-responder-id=localhost:3223",
                "--msg-signer-key=MC4CAQAwBQYDK2VwBCIEIC50QXQll2Y9qxztvmsUgcBBIxkmk7EQjxzQTa926bKo",
                "--network=network.toml",
                "--ledger-path=ledger",
                "--sealed-block-signing-key=key",
            ];
            Config::try_parse_from(required_args.iter().chain(peer_auth_args))
        };

        // Until it is set, tokens are checked and nothing is rejected.
        let config = parse(&[]).unwrap();
        assert_eq!(config.peer_auth, PeerAuthMode::Log);
        assert_eq!(config.peer_auth_max_clock_skew, Duration::from_secs(300));

        for (arg, mode) in [
            ("off", PeerAuthMode::Off),
            ("log", PeerAuthMode::Log),
            ("enforce", PeerAuthMode::Enforce),
        ] {
            let config = parse(&["--peer-auth", arg]).unwrap();
            assert_eq!(config.peer_auth, mode);
            assert_eq!(mode.to_string(), arg);
        }

        let config = parse(&["--peer-auth-max-clock-skew", "60"]).unwrap();
        assert_eq!(config.peer_auth_max_clock_skew, Duration::from_secs(60));

        assert!(parse(&["--peer-auth", "on"]).is_err());
    }

    #[test]
    /// Should successfully decode an Ed25519 private key.
    fn test_keypair_from_base64() {
        // openssl genpkey -algorithm ed25519 -outform DER | openssl base64
        let private_key = "MC4CAQAwBQYDK2VwBCIEIFMx+OdFIVsMAXNDuOFtxrl/CiQRIblFjaf4/mQetmrq";

        assert!(keypair_from_base64(private_key).is_ok());
    }
}
