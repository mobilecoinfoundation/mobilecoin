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
    ///
    /// The file may be shared by several nodes, and so may list the local node
    /// among the peers it describes. What is returned is the local node's view
    /// of the network, see [Self::normalize_for_local_node].
    pub fn load_from_path(path: impl AsRef<Path>, local_node_id: &NodeID) -> Result<Self, Error> {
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

        Self::parse(&data, format)?.normalize_for_local_node(local_node_id)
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

    /// Turn a parsed configuration into the local node's view of the network.
    ///
    /// The same file can be given to every node it describes, in which case it
    /// lists the local node next to its peers. A node does not connect to
    /// itself, and SCP takes a node's agreement with itself as given, so the
    /// local node is taken out:
    /// - It is removed from `broadcast_peers` and `known_peers`.
    /// - It is removed from each quorum set that has it as a member, and the
    ///   threshold of that set is lowered by one, since the vote that threshold
    ///   counted on is our own. Quorum sets that do not have it as a member,
    ///   including ones nested in or around a set that does, are left as they
    ///   are.
    /// - Its entry in `tx_source_urls` is removed.
    ///
    /// A configuration that does not mention the local node comes back
    /// unchanged.
    ///
    /// The configuration is also sanity-tested:
    /// - Each responder ID is listed once.
    /// - The peer listed under our responder ID has our message signing key,
    ///   and no peer listed under another responder ID has it.
    /// - Each quorum set has at least as many members as its threshold.
    /// - Each `tx_source_urls` entry belongs to us or to one of the listed
    ///   peers.
    /// - We have at least one source of transactions, if we have any peers to
    ///   broadcast to.
    fn normalize_for_local_node(mut self, local_node_id: &NodeID) -> Result<Self, Error> {
        let listed_responder_ids = self.listed_responder_ids()?;

        self.broadcast_peers = Self::without_local_node(self.broadcast_peers, local_node_id)?;
        self.known_peers = self
            .known_peers
            .map(|peers| Self::without_local_node(peers, local_node_id))
            .transpose()?;

        self.quorum_set =
            Self::remove_from_quorum_set(&self.quorum_set, &local_node_id.responder_id);
        if !self.quorum_set.is_valid() {
            return Err(Error::InvalidQuorumSet);
        }

        self.tx_source_urls.remove(&local_node_id.responder_id);
        if let Some(responder_id) = self
            .tx_source_urls
            .keys()
            .find(|responder_id| !listed_responder_ids.contains(*responder_id))
        {
            return Err(Error::UnknownTxSourcePeer(responder_id.clone()));
        }

        if !self.broadcast_peers.is_empty() && self.tx_source_urls.is_empty() {
            return Err(Error::MissingTxSourceUrls);
        }

        Ok(self)
    }

    /// The responder IDs of all broadcast and known peers. Each may only be
    /// listed once.
    fn listed_responder_ids(&self) -> Result<HashSet<ResponderId>, Error> {
        let peer_uris = self
            .broadcast_peers
            .iter()
            .chain(self.known_peers.iter().flatten());
        let mut responder_ids = HashSet::default();
        for peer_uri in peer_uris {
            let responder_id = peer_uri
                .responder_id()
                .map_err(|err| Error::UriConversion(peer_uri.to_string(), err))?;

            if !responder_ids.insert(responder_id.clone()) {
                return Err(Error::DuplicateResponderId(responder_id));
            }
        }
        Ok(responder_ids)
    }

    /// A list of peers with the local node taken out.
    fn without_local_node(
        peers: Vec<PeerUri>,
        local_node_id: &NodeID,
    ) -> Result<Vec<PeerUri>, Error> {
        let mut other_peers = Vec::with_capacity(peers.len());
        for peer_uri in peers {
            let NodeID {
                responder_id,
                public_key,
            } = peer_uri
                .node_id()
                .map_err(|err| Error::UriConversion(peer_uri.to_string(), err))?;

            // The two halves of the identity are compared separately because
            // `NodeID` equality only looks at the public key. A peer that
            // matches us on one half only is a mistake in the file or in our
            // own settings. Dropping it would hide that we are not the node
            // our peers expect, and keeping it would leave us waiting on votes
            // from a peer that is really ourselves.
            match (
                responder_id == local_node_id.responder_id,
                public_key == local_node_id.public_key,
            ) {
                (true, true) => {}
                (true, false) => return Err(Error::LocalNodeKeyMismatch(responder_id)),
                (false, true) => return Err(Error::LocalNodeResponderIdMismatch(responder_id)),
                (false, false) => other_peers.push(peer_uri),
            }
        }
        Ok(other_peers)
    }

    /// Remove a node from a quorum set and from the sets nested in it,
    /// lowering the threshold of each set it was a member of by one.
    fn remove_from_quorum_set(
        quorum_set: &QuorumSet<ResponderId>,
        responder_id: &ResponderId,
    ) -> QuorumSet<ResponderId> {
        let mut threshold = quorum_set.threshold;
        let mut members = Vec::with_capacity(quorum_set.members.len());
        for member in quorum_set.members.iter() {
            match &**member {
                Some(QuorumSetMember::Node(node)) if node == responder_id => {
                    threshold = threshold.saturating_sub(1);
                }
                Some(QuorumSetMember::InnerSet(inner_set)) => members.push(
                    QuorumSetMember::InnerSet(Self::remove_from_quorum_set(
                        inner_set,
                        responder_id,
                    ))
                    .into(),
                ),
                _ => members.push(member.clone()),
            }
        }
        QuorumSet { threshold, members }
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

    // A node that none of the configurations below list.
    const UNLISTED: &str = "insecure-mcp://0.0.0.0:8081?consensus-msg-key=MCowBQYDK2VwAyEA-21ShHmvuuynH7EcIgkdH2dWxCojgnWYbHxLrRseQ1s=";

    fn responder_id(src: &str) -> ResponderId {
        ResponderId::from_str(src).unwrap()
    }

    fn node_id(peer_uri: &str) -> NodeID {
        PeerUri::from_str(peer_uri).unwrap().node_id().unwrap()
    }

    fn parse_toml(input_toml: &str) -> NetworkConfig {
        NetworkConfig::parse(input_toml, Format::Toml).expect("failed parsing toml")
    }

    /// A configuration in which `peers` all broadcast to each other, are the
    /// members of a single quorum set with the given `threshold`, and each
    /// have a ledger archive.
    fn dense_toml(threshold: u32, peers: &[&str]) -> String {
        let responder_ids: Vec<ResponderId> = peers
            .iter()
            .map(|peer| node_id(peer).responder_id)
            .collect();
        let broadcast_peers: Vec<String> = peers.iter().map(|peer| format!("{peer:?}")).collect();
        let members: Vec<String> = responder_ids
            .iter()
            .map(|id| format!(r#"{{ type = "Node", args = "{id}" }}"#))
            .collect();
        let tx_source_urls: Vec<String> = responder_ids
            .iter()
            .map(|id| format!(r#""{id}" = "file:///tmp/dump-{id}""#))
            .collect();
        format!(
            r#"
                version = 2
                broadcast_peers = [{}]
                quorum_set = {{ threshold = {threshold}, members = [{}] }}

                [tx_source_urls]
                {}
            "#,
            broadcast_peers.join(", "),
            members.join(", "),
            tx_source_urls.join("\n"),
        )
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
            let network = network
                .normalize_for_local_node(&node_id(UNLISTED))
                .expect("normalization failed");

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

    // One file listing all three nodes gives each of them what a file written
    // for that node alone gives it: the two others, and one less vote to
    // collect, since its own is a given.
    #[parameterized(
        node_1 = { PEER_1 },
        node_2 = { PEER_2 },
        node_3 = { PEER_3 },
    )]
    fn test_shared_config_matches_per_node_config(local: &str) {
        let all = [PEER_1, PEER_2, PEER_3];
        let others: Vec<&str> = all.into_iter().filter(|peer| *peer != local).collect();
        let local = node_id(local);

        let per_node = parse_toml(&dense_toml(1, &others));
        let shared = parse_toml(&dense_toml(2, &all))
            .normalize_for_local_node(&local)
            .expect("normalization failed");
        assert_eq!(shared, per_node);

        assert_eq!(
            shared.quorum_set(),
            QuorumSet::new_with_node_ids(1, others.iter().map(|peer| node_id(peer)).collect())
        );
        assert_eq!(shared.broadcast_peers().len(), 2);
        assert_eq!(shared.tx_source_urls().len(), 2);

        // A file that does not list the local node is taken as it is.
        assert_eq!(
            per_node
                .clone()
                .normalize_for_local_node(&local)
                .expect("normalization failed"),
            per_node
        );
    }

    // A threshold only changes if the local node was a member of that set.
    #[test]
    fn test_local_node_outside_quorum_set() {
        // PEER_3 is a known peer here, and the quorum set is 2 of the other two.
        let network = parse_toml(&three_peer_toml(
            r#"
                "0.0.0.0:8082" = "file:///tmp/dump-8082"
                "0.0.0.0:8084" = "file:///tmp/dump-8084"
            "#,
        ));
        let normalized = network
            .clone()
            .normalize_for_local_node(&node_id(PEER_3))
            .expect("normalization failed");

        assert_eq!(normalized.quorum_set, network.quorum_set);
        assert_eq!(normalized.broadcast_peers, network.broadcast_peers);
        assert_eq!(normalized.known_peers, Some(vec![]));
        assert_eq!(normalized.tx_source_urls(), vec!["file:///tmp/dump-8082"]);
    }

    #[test]
    fn test_local_node_in_inner_quorum_set() {
        let [local, a, b, c] = ["local:443", "a:443", "b:443", "c:443"].map(responder_id);
        let quorum_set = |inner_threshold: u32, inner_nodes: Vec<ResponderId>| {
            QuorumSet::new(
                2,
                vec![
                    QuorumSetMember::Node(a.clone()),
                    QuorumSetMember::Node(b.clone()),
                    QuorumSetMember::InnerSet(QuorumSet::new_with_node_ids(
                        inner_threshold,
                        inner_nodes,
                    )),
                ],
            )
        };

        // Only the set that had the local node as a member changes.
        assert_eq!(
            NetworkConfig::remove_from_quorum_set(
                &quorum_set(2, vec![local.clone(), c.clone()]),
                &local
            ),
            quorum_set(1, vec![c.clone()])
        );

        // A set of the local node alone is left empty and always satisfied.
        assert_eq!(
            NetworkConfig::remove_from_quorum_set(&quorum_set(1, vec![local.clone()]), &local),
            quorum_set(0, vec![])
        );
    }

    #[test]
    fn test_validate() {
        let local = node_id(UNLISTED);

        // Sources for a broadcast peer and for a known peer are both fine.
        let network = parse_toml(&three_peer_toml(
            r#"
                "0.0.0.0:8082" = "file:///tmp/dump-8082"
                "0.0.0.0:8084" = "file:///tmp/dump-8084"
            "#,
        ))
        .normalize_for_local_node(&local)
        .expect("normalization failed");
        assert_eq!(network.tx_source_urls().len(), 2);

        // A source for something that is not a configured peer.
        let network = parse_toml(&three_peer_toml(
            r#"
                "0.0.0.0:8082" = "file:///tmp/dump-8082"
                "0.0.0.0:9999" = "file:///tmp/dump-9999"
            "#,
        ));
        assert_matches!(
            network.normalize_for_local_node(&local),
            Err(Error::UnknownTxSourcePeer(id)) if id == responder_id("0.0.0.0:9999")
        );

        // Peers, but nowhere to get transactions from.
        assert_matches!(
            parse_toml(&three_peer_toml("")).normalize_for_local_node(&local),
            Err(Error::MissingTxSourceUrls)
        );

        // Our responder ID is listed with a key that is not ours.
        let network = parse_toml(&dense_toml(2, &[PEER_1, PEER_2, PEER_3]));
        let wrong_key = NodeID {
            responder_id: responder_id("0.0.0.0:8082"),
            public_key: node_id(UNLISTED).public_key,
        };
        assert_matches!(
            network.clone().normalize_for_local_node(&wrong_key),
            Err(Error::LocalNodeKeyMismatch(id)) if id == responder_id("0.0.0.0:8082")
        );

        // Our key is listed under a responder ID that is not ours.
        let wrong_responder_id = NodeID {
            responder_id: responder_id("0.0.0.0:8081"),
            public_key: node_id(PEER_1).public_key,
        };
        assert_matches!(
            network.normalize_for_local_node(&wrong_responder_id),
            Err(Error::LocalNodeResponderIdMismatch(id)) if id == responder_id("0.0.0.0:8082")
        );

        // A threshold that the members of the set cannot meet.
        assert_matches!(
            parse_toml(&dense_toml(4, &[PEER_1, PEER_2, PEER_3]))
                .normalize_for_local_node(&node_id(PEER_1)),
            Err(Error::InvalidQuorumSet)
        );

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
        assert_matches!(
            parse_toml(&input_toml).normalize_for_local_node(&local),
            Err(Error::DuplicateResponderId(id)) if id == responder_id("0.0.0.0:8082")
        );
    }
}
