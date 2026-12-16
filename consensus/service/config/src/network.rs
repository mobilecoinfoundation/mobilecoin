// Copyright (c) 2018-2022 The MobileCoin Foundation

//! Consensus network configuration.

use crate::error::Error;
use mc_common::{HashMap, HashSet, NodeID, ResponderId};
use mc_consensus_scp::{QuorumSet, QuorumSetMember};
use mc_util_uri::{ConnectionUri, ConsensusPeerUri as PeerUri};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs, path::Path};

/// The network configuration file format version this code understands.
///
/// Files must carry a `version` field holding exactly this value. Files in the
/// earlier, unversioned format are rejected.
pub const NETWORK_CONFIG_VERSION: u32 = 2;

/// Consensus network configuration.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq, Hash)]
pub struct NetworkConfig {
    /// The format version of the configuration file. Must be
    /// [NETWORK_CONFIG_VERSION].
    pub version: u32,

    /// The set of nodes which you trust to validate transactions.
    pub quorum_set: QuorumSet<ResponderId>,

    /// List of peers we connect to.
    pub broadcast_peers: Vec<PeerUri>,

    /// URLs to use for transaction data, keyed by the responder ID of the peer
    /// whose ledger archive the URL points at.
    pub tx_source_urls: BTreeMap<ResponderId, String>,

    /// Optional list of peers we are aware of.
    pub known_peers: Option<Vec<PeerUri>>,
}

/// The serialization formats a network configuration file can use.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Format {
    Toml,
    Json,
}

/// The only part of a network configuration file that is read before its
/// version is known to be supported.
#[derive(Deserialize)]
struct VersionHeader {
    version: Option<u32>,
}

impl NetworkConfig {
    /// Get the network configuration by loading the network.toml/json file.
    pub fn load_from_path(
        path: impl AsRef<Path>,
        peer_responder_id: &ResponderId,
    ) -> Result<Self, Error> {
        let path = path.as_ref();

        // Read configuration file.
        let data = fs::read_to_string(path)?;

        // Parse configuration file.
        let format = match path.extension().and_then(|ext| ext.to_str()) {
            None => Err(Error::PathExtension),
            Some("toml") => Ok(Format::Toml),
            Some("json") => Ok(Format::Json),
            Some(ext) => Err(Error::UnrecognizedExtension(ext.to_string())),
        }?;
        let network = Self::parse(&data, format)?;

        network.validate(peer_responder_id)?;

        // Success.
        Ok(network)
    }

    /// Parse the contents of a network configuration file.
    ///
    /// The version is checked before anything else is looked at, so that a
    /// file in an unsupported format is reported as such instead of as
    /// whichever field happens to differ between the formats.
    fn parse(data: &str, format: Format) -> Result<Self, Error> {
        let header: VersionHeader = match format {
            Format::Toml => toml::from_str(data)?,
            Format::Json => serde_json::from_str(data)?,
        };
        match header.version {
            None => return Err(Error::MissingNetworkConfigVersion(NETWORK_CONFIG_VERSION)),
            Some(NETWORK_CONFIG_VERSION) => {}
            Some(version) => {
                return Err(Error::UnsupportedNetworkConfigVersion(
                    version,
                    NETWORK_CONFIG_VERSION,
                ))
            }
        }

        Ok(match format {
            Format::Toml => toml::from_str(data)?,
            Format::Json => serde_json::from_str(data)?,
        })
    }

    /// Sanity-test a parsed configuration:
    /// - Our responder ID should not appear in `broadcast_peers` or
    ///   `known_peers`. This also ensures it is not part of the quorum set.
    /// - Each responder ID is unique.
    /// - Each `tx_source_urls` entry belongs to one of the configured peers.
    /// - We have at least one source of transactions, if we have any peers
    ///   configured.
    fn validate(&self, peer_responder_id: &ResponderId) -> Result<(), Error> {
        let peer_uris = self
            .broadcast_peers
            .iter()
            .chain(self.known_peers.iter().flatten());
        let mut spotted_responder_ids = HashSet::default();
        for peer_uri in peer_uris {
            let responder_id = peer_uri
                .responder_id()
                .map_err(|err| Error::UriConversion(peer_uri.to_string(), err))?;

            if peer_responder_id == &responder_id {
                return Err(Error::KnownPeersContainsSelf(responder_id));
            }

            if !spotted_responder_ids.insert(responder_id.clone()) {
                return Err(Error::DuplicateResponderId(responder_id));
            }
        }

        if let Some(responder_id) = self
            .tx_source_urls
            .keys()
            .find(|responder_id| !spotted_responder_ids.contains(*responder_id))
        {
            return Err(Error::UnknownTxSourcePeer(responder_id.clone()));
        }

        if !self.broadcast_peers.is_empty() && self.tx_source_urls.is_empty() {
            return Err(Error::MissingTxSourceUrls);
        }

        Ok(())
    }

    /// Get the list of URLs to use for transaction data.
    pub fn tx_source_urls(&self) -> Vec<String> {
        self.tx_source_urls.values().cloned().collect()
    }

    /// Construct a quorum set from the configuration.
    pub fn quorum_set(&self) -> QuorumSet {
        if !self.quorum_set.is_valid() {
            panic!("invalid quorum set: {:?}", self.quorum_set);
        }

        Self::resolve_quorum_set(&self.quorum_set, &self.peer_node_ids())
    }

    /// Resolve the signing identities of all broadcast and known peers.
    pub fn peer_node_ids(&self) -> HashMap<ResponderId, NodeID> {
        let mut peer_map: HashMap<ResponderId, NodeID> = self
            .broadcast_peers
            .iter()
            .map(|uri| {
                (
                    uri.responder_id()
                        .unwrap_or_else(|e| panic!("unable to get responder_id for {uri}: {e:?}")),
                    uri.node_id()
                        .unwrap_or_else(|e| panic!("unable to get node_id for {uri}: {e:?}")),
                )
            })
            .collect();

        if let Some(known_peers) = self.known_peers.as_ref() {
            for uri in known_peers.iter() {
                let responder_id = uri
                    .responder_id()
                    .unwrap_or_else(|e| panic!("unable to get responder_id for {uri}: {e:?}"));
                let node_id = uri
                    .node_id()
                    .unwrap_or_else(|e| panic!("unable to get node_id for {uri}: {e:?}"));
                if peer_map.get(&responder_id).unwrap_or(&node_id) != &node_id {
                    panic!("node id mismatch for {responder_id}");
                } else {
                    peer_map.insert(responder_id, node_id);
                }
            }
        }

        peer_map
    }

    /// Get the list of peers we connect and broadcast messages to.
    pub fn broadcast_peers(&self) -> Vec<PeerUri> {
        self.broadcast_peers.clone()
    }

    // Convert a QuorumSet<ResponderId> -> QuorumSet<NodeID> based on a
    // ResponderID -> NodeID map.
    fn resolve_quorum_set(
        src: &QuorumSet<ResponderId>,
        peer_map: &HashMap<ResponderId, NodeID>,
    ) -> QuorumSet<NodeID> {
        let members = src
            .members
            .iter()
            .filter_map(|member| {
                (*member).as_ref().map(|member| match member {
                    QuorumSetMember::Node(responder_id) => QuorumSetMember::Node(
                        peer_map
                            .get(responder_id)
                            .unwrap_or_else(|| {
                                panic!("Unknown responder_id {responder_id} in quorum set")
                            })
                            .clone(),
                    ),
                    QuorumSetMember::InnerSet(qs_config) => {
                        QuorumSetMember::InnerSet(Self::resolve_quorum_set(qs_config, peer_map))
                    }
                })
            })
            .collect();
        QuorumSet::new(src.threshold, members)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use assert_matches::assert_matches;
    use base64::{engine::general_purpose::STANDARD as BASE64_ENGINE, Engine};
    use mc_crypto_keys::{DistinguishedEncoding, Ed25519Public};
    use std::str::FromStr;
    use yare::parameterized;

    const PEER_1: &str = "insecure-mcp://0.0.0.0:8082?consensus-msg-key=MCowBQYDK2VwAyEA_ii3rCch5qhMbLZ2vVgpQr1iTrq1BBN2-i0mMPuAJhQ=";
    const PEER_2: &str = "insecure-mcp://0.0.0.0:8083?consensus-msg-key=MCowBQYDK2VwAyEA9C-J6AUm9XnSjrGEhplQpp_jMPNwIxBovFJrJRXtoVA=";
    const PEER_3: &str = "insecure-mcp://0.0.0.0:8084?consensus-msg-key=MCowBQYDK2VwAyEAzxKNVxaVfJ4xELeA1bQ-aa-2HkcYyX2pDGcCqW9mzoo=";

    fn responder_id(src: &str) -> ResponderId {
        ResponderId::from_str(src).unwrap()
    }

    /// A configuration with two broadcast peers, one known peer, and the
    /// given `tx_source_urls` table body.
    fn three_peer_toml(tx_source_urls: &str) -> String {
        format!(
            r#"
                version = 2
                broadcast_peers = ["{PEER_1}", "{PEER_2}"]
                known_peers = ["{PEER_3}"]
                quorum_set = {{ threshold = 2, members = [
                    {{ type = "Node", args = "0.0.0.0:8082" }},
                    {{ type = "Node", args = "0.0.0.0:8083" }},
                ] }}

                [tx_source_urls]
                {tx_source_urls}
            "#
        )
    }

    #[test]
    fn test_network_config_parsing() {
        // Dummy empty configuration.
        {
            let input_toml: &str = r#"
                version = 2
                broadcast_peers = []
                tx_source_urls = {}
                quorum_set = { threshold = 2, members = [] }
            "#;
            let network =
                NetworkConfig::parse(input_toml, Format::Toml).expect("failed parsing toml");

            let input_json: &str = r#"{
                "version": 2,
                "broadcast_peers": [],
                "tx_source_urls": {},
                "quorum_set": {
                    "threshold": 2,
                    "members": []
                }
            }"#;
            let network2 =
                NetworkConfig::parse(input_json, Format::Json).expect("failed parsing json");
            assert_eq!(network, network2);

            assert!(network.peer_node_ids().is_empty());

            assert_eq!(network.version, NETWORK_CONFIG_VERSION);
            assert_eq!(network.quorum_set.threshold, 2);
            assert_eq!(network.quorum_set.members.len(), 0);
            assert_eq!(network.broadcast_peers.len(), 0);
            assert!(network.tx_source_urls().is_empty());
            assert!(network.known_peers.is_none());
        }

        // Real world configuration.
        {
            let input_toml: &str = r#"
                version = 2

                broadcast_peers = [
                    "insecure-mcp://0.0.0.0:8082?consensus-msg-key=MCowBQYDK2VwAyEA_ii3rCch5qhMbLZ2vVgpQr1iTrq1BBN2-i0mMPuAJhQ=",
                    "insecure-mcp://0.0.0.0:8083?consensus-msg-key=MCowBQYDK2VwAyEA9C-J6AUm9XnSjrGEhplQpp_jMPNwIxBovFJrJRXtoVA=",
                ]

                known_peers = [
                    "insecure-mcp://0.0.0.0:8084?consensus-msg-key=MCowBQYDK2VwAyEAzxKNVxaVfJ4xELeA1bQ-aa-2HkcYyX2pDGcCqW9mzoo=",
                ]

                quorum_set = { threshold = 2, members = [
                    # Node 1
                    { type = "Node", args = "0.0.0.0:8082" },

                    # Node 2
                    { type = "Node", args = "0.0.0.0:8083" },

                    # InnerSet containing a single node
                    { type = "InnerSet", args = { threshold = 1, members = [
                        { type = "Node", args = "0.0.0.0:8084" },
                    ] } },
                ] }

                [tx_source_urls]
                "0.0.0.0:8083" = "file:///tmp/dump-8083"
                "0.0.0.0:8082" = "file:///tmp/dump-8082"
            "#;
            let network =
                NetworkConfig::parse(input_toml, Format::Toml).expect("failed parsing toml");

            let input_json: &str = r#"{
                "version": 2,

                "broadcast_peers": [
                    "insecure-mcp://0.0.0.0:8082?consensus-msg-key=MCowBQYDK2VwAyEA_ii3rCch5qhMbLZ2vVgpQr1iTrq1BBN2-i0mMPuAJhQ=",
                    "insecure-mcp://0.0.0.0:8083?consensus-msg-key=MCowBQYDK2VwAyEA9C-J6AUm9XnSjrGEhplQpp_jMPNwIxBovFJrJRXtoVA="
                ],

                "tx_source_urls": {
                    "0.0.0.0:8082": "file:///tmp/dump-8082",
                    "0.0.0.0:8083": "file:///tmp/dump-8083"
                },

                "known_peers": [
                    "insecure-mcp://0.0.0.0:8084?consensus-msg-key=MCowBQYDK2VwAyEAzxKNVxaVfJ4xELeA1bQ-aa-2HkcYyX2pDGcCqW9mzoo="
                ],

                "quorum_set": { "threshold": 2, "members": [
                    { "type": "Node", "args": "0.0.0.0:8082" },
                    { "type": "Node", "args": "0.0.0.0:8083" },
                    { "type": "InnerSet", "args": { "threshold": 1, "members": [
                        { "type": "Node", "args": "0.0.0.0:8084" }
                    ] } }
                ] }
            }"#;
            let network2 =
                NetworkConfig::parse(input_json, Format::Json).expect("failed parsing json");

            assert_eq!(network, network2);
            network
                .validate(&responder_id("0.0.0.0:8081"))
                .expect("validation failed");

            // The URLs come back ordered by responder ID, whatever the order in the
            // file.
            assert_eq!(
                network.tx_source_urls(),
                vec![
                    "file:///tmp/dump-8082".to_string(),
                    "file:///tmp/dump-8083".to_string()
                ]
            );

            let peer_node_ids = network.peer_node_ids();
            assert_eq!(peer_node_ids.len(), 3);
            for uri in network
                .broadcast_peers
                .iter()
                .chain(network.known_peers.iter().flatten())
            {
                let expected = uri.node_id().unwrap();
                let actual = &peer_node_ids[&uri.responder_id().unwrap()];
                assert_eq!(actual.responder_id, expected.responder_id);
                assert_eq!(actual.public_key, expected.public_key);
            }

            let quorum_set = network.quorum_set();
            assert_eq!(
                quorum_set.members[0],
                QuorumSetMember::Node(NodeID {
                    responder_id: ResponderId::from_str("0.0.0.0:8082").unwrap(),
                    public_key: Ed25519Public::try_from_der(
                        &BASE64_ENGINE
                            .decode("MCowBQYDK2VwAyEA/ii3rCch5qhMbLZ2vVgpQr1iTrq1BBN2+i0mMPuAJhQ=")
                            .unwrap()
                    )
                    .unwrap()
                })
            );
            assert_eq!(
                quorum_set.members[1],
                QuorumSetMember::Node(NodeID {
                    responder_id: ResponderId::from_str("0.0.0.0:8083").unwrap(),
                    public_key: Ed25519Public::try_from_der(
                        &BASE64_ENGINE
                            .decode("MCowBQYDK2VwAyEA9C+J6AUm9XnSjrGEhplQpp/jMPNwIxBovFJrJRXtoVA=")
                            .unwrap()
                    )
                    .unwrap()
                })
            );
            assert_eq!(
                quorum_set.members[2],
                QuorumSetMember::InnerSet(QuorumSet::new_with_node_ids(
                    1,
                    vec![NodeID {
                        responder_id: ResponderId::from_str("0.0.0.0:8084").unwrap(),
                        public_key: Ed25519Public::try_from_der(
                            &BASE64_ENGINE
                                .decode(
                                    "MCowBQYDK2VwAyEAzxKNVxaVfJ4xELeA1bQ+aa+2HkcYyX2pDGcCqW9mzoo="
                                )
                                .unwrap()
                        )
                        .unwrap()
                    }]
                ))
            );
        }
    }

    // A file in the unversioned format that preceded version 2 is rejected for
    // its missing version, not for whichever field changed shape since.
    #[test]
    fn test_unversioned_config_is_rejected() {
        let input_toml: &str = r#"
            broadcast_peers = [
                "mcp://peer1.test.mobilecoin.com:443/?consensus-msg-key=MCowBQYDK2VwAyEA-21ShHmvuuynH7EcIgkdH2dWxCojgnWYbHxLrRseQ1s=",
                "mcp://peer2.test.mobilecoin.com:443/?consensus-msg-key=MCowBQYDK2VwAyEA0MaP19zCG3C87t98UOemqip3R9hmmaPmcSFAaehPQzQ=",
            ]

            known_peers = [
                "mcp://peer3.test.mobilecoin.com:443/?consensus-msg-key=MCowBQYDK2VwAyEAk-iUVhhmmXn23VCJP0xqqtJabA9oQaJwdrHwHnfeJco=",
            ]

            quorum_set = { threshold = 2, members = [
                # Node 1
                { type = "Node", args = "peer1.test.mobilecoin.com:443" },

                # Node 2
                { type = "Node", args = "peer2.test.mobilecoin.com:443" },
            ] }

            tx_source_urls = [
                "https://s3-us-west-1.amazonaws.com/mobilecoin.chain/node1.test.mobilecoin.com/",
                "https://s3-us-west-1.amazonaws.com/mobilecoin.chain/node2.test.mobilecoin.com/",
            ]
        "#;
        assert_matches!(
            NetworkConfig::parse(input_toml, Format::Toml),
            Err(Error::MissingNetworkConfigVersion(NETWORK_CONFIG_VERSION))
        );

        let input_json: &str = r#"{
            "broadcast_peers": [],
            "tx_source_urls": ["file:///tmp/dump"],
            "quorum_set": { "threshold": 0, "members": [] }
        }"#;
        assert_matches!(
            NetworkConfig::parse(input_json, Format::Json),
            Err(Error::MissingNetworkConfigVersion(NETWORK_CONFIG_VERSION))
        );
    }

    #[parameterized(
        zero = { 0 },
        one = { 1 },
        three = { 3 },
    )]
    fn test_unsupported_version_is_rejected(version: u32) {
        let input_toml = format!(
            r#"
                version = {version}
                broadcast_peers = []
                tx_source_urls = {{}}
                quorum_set = {{ threshold = 0, members = [] }}
            "#
        );
        assert_matches!(
            NetworkConfig::parse(&input_toml, Format::Toml),
            Err(Error::UnsupportedNetworkConfigVersion(found, NETWORK_CONFIG_VERSION))
                if found == version
        );

        let input_json = format!(
            r#"{{
                "version": {version},
                "broadcast_peers": [],
                "tx_source_urls": {{}},
                "quorum_set": {{ "threshold": 0, "members": [] }}
            }}"#
        );
        assert_matches!(
            NetworkConfig::parse(&input_json, Format::Json),
            Err(Error::UnsupportedNetworkConfigVersion(found, NETWORK_CONFIG_VERSION))
                if found == version
        );
    }

    #[test]
    fn test_validate() {
        let local = responder_id("0.0.0.0:8081");

        // Sources for a broadcast peer and for a known peer are both fine.
        let network = NetworkConfig::parse(
            &three_peer_toml(
                r#"
                    "0.0.0.0:8082" = "file:///tmp/dump-8082"
                    "0.0.0.0:8084" = "file:///tmp/dump-8084"
                "#,
            ),
            Format::Toml,
        )
        .expect("failed parsing toml");
        network.validate(&local).expect("validation failed");
        assert_eq!(network.tx_source_urls().len(), 2);

        // A source for something that is not a configured peer.
        let network = NetworkConfig::parse(
            &three_peer_toml(
                r#"
                    "0.0.0.0:8082" = "file:///tmp/dump-8082"
                    "0.0.0.0:9999" = "file:///tmp/dump-9999"
                "#,
            ),
            Format::Toml,
        )
        .expect("failed parsing toml");
        assert_matches!(
            network.validate(&local),
            Err(Error::UnknownTxSourcePeer(id)) if id == responder_id("0.0.0.0:9999")
        );

        // Peers, but nowhere to get transactions from.
        let network =
            NetworkConfig::parse(&three_peer_toml(""), Format::Toml).expect("failed parsing toml");
        assert_matches!(network.validate(&local), Err(Error::MissingTxSourceUrls));

        // Our own responder ID among the peers.
        let network = NetworkConfig::parse(
            &three_peer_toml(r#""0.0.0.0:8082" = "file:///tmp/dump-8082""#),
            Format::Toml,
        )
        .expect("failed parsing toml");
        for own in ["0.0.0.0:8082", "0.0.0.0:8084"] {
            assert_matches!(
                network.validate(&responder_id(own)),
                Err(Error::KnownPeersContainsSelf(id)) if id == responder_id(own)
            );
        }

        // The same responder ID twice.
        let input_toml = format!(
            r#"
                version = 2
                broadcast_peers = ["{PEER_1}"]
                known_peers = ["{PEER_1}"]
                quorum_set = {{ threshold = 1, members = [
                    {{ type = "Node", args = "0.0.0.0:8082" }},
                ] }}

                [tx_source_urls]
                "0.0.0.0:8082" = "file:///tmp/dump-8082"
            "#
        );
        let network = NetworkConfig::parse(&input_toml, Format::Toml).expect("failed parsing toml");
        assert_matches!(
            network.validate(&local),
            Err(Error::DuplicateResponderId(id)) if id == responder_id("0.0.0.0:8082")
        );
    }
}
