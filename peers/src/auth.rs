// Copyright (c) 2026 The MobileCoin Foundation

//! Tokens with which a consensus node proves to a peer which node it is.
//!
//! A node signs a token with its message signing key and sends it in the
//! [PEER_AUTH_HEADER] gRPC header of each call it makes to a peer. The peer
//! checks the signature against the message signing key it has configured for
//! the sending node.
//!
//! A token names the node it was made for and carries the time it was made
//! at. It is not tied to the request it is sent with, so whoever holds one
//! can use it for other calls, but only to the node it names and only until
//! it is too old for that node to accept.

use base64::{engine::general_purpose::STANDARD as BASE64_ENGINE, Engine};
use core::{
    fmt::{Display, Formatter, Result as FmtResult},
    str::FromStr,
    time::Duration,
};
use displaydoc::Display;
use mc_common::ResponderId;
use mc_crypto_digestible::{DigestTranscript, Digestible, MerlinTranscript};
use mc_crypto_keys::{Ed25519Pair, Ed25519Public, Ed25519Signature, Signer, Verifier};

/// The gRPC header a peer authentication token is sent in.
///
/// This is not the `authorization` header: a node that does not know about
/// peer authentication tokens rejects an `authorization` header it cannot
/// parse, and ignores a header it does not know.
pub const PEER_AUTH_HEADER: &str = "mc-peer-auth";

/// The version at the start of an encoded token.
const TOKEN_VERSION: &str = "v1";

/// The domain of the signed digest. It differs from the domain consensus
/// messages are signed under, so that a token signature can never pass as the
/// signature of a consensus message, or the other way around.
const TOKEN_DOMAIN: &[u8] = b"peer-auth";

/// An error in making, parsing or verifying a [PeerAuthToken].
#[derive(Clone, Debug, Display, Eq, PartialEq)]
pub enum PeerAuthError {
    /// Malformed peer authentication token
    Malformed,
    /// Peer authentication token was made for {0}
    WrongReceiver(ResponderId),
    /// Peer authentication token was made at {0}, too far from our time {1}
    ClockSkew(u64, u64),
    /// Invalid peer authentication token signature
    BadSignature,
    /// Responder ID '{0}' cannot be used in a peer authentication token
    InvalidResponderId(ResponderId),
    /// Failed signing peer authentication token
    Signing,
}

/// A statement signed by `sender` that a call to `receiver` comes from it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerAuthToken {
    /// The node that made the token.
    sender: ResponderId,

    /// The node the token was made for.
    receiver: ResponderId,

    /// When the token was made, in seconds since the unix epoch.
    timestamp: u64,

    /// The sender's signature over the chain ID and the fields above.
    signature: Ed25519Signature,
}

impl PeerAuthToken {
    /// Make a token.
    ///
    /// # Arguments
    /// * `signer` - The message signing key of the sending node.
    /// * `chain_id` - The chain ID of the network both nodes are part of.
    /// * `sender` - The responder ID of the sending node.
    /// * `receiver` - The responder ID of the node the token is for.
    /// * `now` - The current time, as a duration since the unix epoch.
    pub fn sign(
        signer: &Ed25519Pair,
        chain_id: &str,
        sender: &ResponderId,
        receiver: &ResponderId,
        now: Duration,
    ) -> Result<Self, PeerAuthError> {
        // The encoded token separates its fields with spaces and is sent as a gRPC
        // header value, which has to be printable ASCII. The receiver parses each
        // responder ID back with `ResponderId::from_str`.
        for responder_id in [sender, receiver] {
            if ResponderId::from_str(&responder_id.0).is_err()
                || !responder_id.0.chars().all(|c| c.is_ascii_graphic())
            {
                return Err(PeerAuthError::InvalidResponderId(responder_id.clone()));
            }
        }

        let timestamp = now.as_secs();
        let signature = signer
            .try_sign(&Self::contents_hash(chain_id, sender, receiver, timestamp))
            .map_err(|_| PeerAuthError::Signing)?;

        Ok(Self {
            sender: sender.clone(),
            receiver: receiver.clone(),
            timestamp,
            signature,
        })
    }

    /// Check that the token was made for us, recently, by the holder of the
    /// given key.
    ///
    /// The caller chooses `public_key` by looking up [Self::sender] among the
    /// nodes it knows.
    ///
    /// # Arguments
    /// * `public_key` - The message signing key expected of the sender.
    /// * `chain_id` - The chain ID of the network we are part of.
    /// * `receiver` - Our responder ID.
    /// * `now` - The current time, as a duration since the unix epoch.
    /// * `max_skew` - How far the time the token was made at may be from `now`,
    ///   in either direction.
    pub fn verify(
        &self,
        public_key: &Ed25519Public,
        chain_id: &str,
        receiver: &ResponderId,
        now: Duration,
        max_skew: Duration,
    ) -> Result<(), PeerAuthError> {
        if &self.receiver != receiver {
            return Err(PeerAuthError::WrongReceiver(self.receiver.clone()));
        }

        let now = now.as_secs();
        if now.abs_diff(self.timestamp) > max_skew.as_secs() {
            return Err(PeerAuthError::ClockSkew(self.timestamp, now));
        }

        public_key
            .verify(
                &Self::contents_hash(chain_id, &self.sender, &self.receiver, self.timestamp),
                &self.signature,
            )
            .map_err(|_| PeerAuthError::BadSignature)
    }

    /// The node that made the token. This is only a claim until [Self::verify]
    /// succeeds with that node's key.
    pub fn sender(&self) -> &ResponderId {
        &self.sender
    }

    /// The node the token was made for.
    pub fn receiver(&self) -> &ResponderId {
        &self.receiver
    }

    /// When the token was made, in seconds since the unix epoch.
    pub fn timestamp(&self) -> u64 {
        self.timestamp
    }

    /// The digest that is signed.
    fn contents_hash(
        chain_id: &str,
        sender: &ResponderId,
        receiver: &ResponderId,
        timestamp: u64,
    ) -> [u8; 32] {
        let mut contents_hash = [0u8; 32];
        let mut transcript = MerlinTranscript::new(TOKEN_DOMAIN);
        chain_id.append_to_transcript(b"chain_id", &mut transcript);
        sender.append_to_transcript(b"sender", &mut transcript);
        receiver.append_to_transcript(b"receiver", &mut transcript);
        timestamp.append_to_transcript(b"timestamp", &mut transcript);
        transcript.extract_digest(&mut contents_hash);
        contents_hash
    }
}

/// The encoded token, as sent in the [PEER_AUTH_HEADER] header:
/// `v1 <sender> <receiver> <timestamp> <base64 signature>`.
impl Display for PeerAuthToken {
    fn fmt(&self, f: &mut Formatter) -> FmtResult {
        write!(
            f,
            "{TOKEN_VERSION} {} {} {} {}",
            self.sender,
            self.receiver,
            self.timestamp,
            BASE64_ENGINE.encode(self.signature.as_ref()),
        )
    }
}

impl FromStr for PeerAuthToken {
    type Err = PeerAuthError;

    fn from_str(src: &str) -> Result<Self, Self::Err> {
        let malformed = PeerAuthError::Malformed;

        let mut fields = src.split(' ');
        let mut next_field = || fields.next().ok_or(PeerAuthError::Malformed);

        if next_field()? != TOKEN_VERSION {
            return Err(malformed);
        }
        let sender = ResponderId::from_str(next_field()?).map_err(|_| malformed.clone())?;
        let receiver = ResponderId::from_str(next_field()?).map_err(|_| malformed.clone())?;
        let timestamp = next_field()?
            .parse::<u64>()
            .map_err(|_| malformed.clone())?;
        let signature = BASE64_ENGINE
            .decode(next_field()?)
            .ok()
            .and_then(|bytes| Ed25519Signature::try_from(bytes.as_slice()).ok())
            .ok_or_else(|| malformed.clone())?;
        if fields.next().is_some() {
            return Err(malformed);
        }

        Ok(Self {
            sender,
            receiver,
            timestamp,
            signature,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mc_peers_test_utils::test_node_id_and_signer;

    const CHAIN_ID: &str = "test";
    const NOW: Duration = Duration::from_secs(1_800_000_000);
    const MAX_SKEW: Duration = Duration::from_secs(300);

    /// A token from node 1 to node 2, with the key and the responder ID a
    /// receiver needs to verify it.
    fn token() -> (PeerAuthToken, Ed25519Public, ResponderId) {
        let (sender, signer) = test_node_id_and_signer(1);
        let (receiver, _) = test_node_id_and_signer(2);
        let token = PeerAuthToken::sign(
            &signer,
            CHAIN_ID,
            &sender.responder_id,
            &receiver.responder_id,
            NOW,
        )
        .unwrap();
        (token, sender.public_key, receiver.responder_id)
    }

    #[test]
    fn verifies_and_survives_encoding() {
        let (token, public_key, receiver) = token();
        let (sender, _) = test_node_id_and_signer(1);
        assert_eq!(token.sender(), &sender.responder_id);
        assert_eq!(token.receiver(), &receiver);
        assert_eq!(token.timestamp(), NOW.as_secs());
        assert_eq!(
            token.verify(&public_key, CHAIN_ID, &receiver, NOW, MAX_SKEW),
            Ok(())
        );

        let encoded = token.to_string();
        // The encoding and the signed contents are what nodes on other versions
        // produce and expect. If this value changes, they no longer verify our
        // tokens, and we no longer verify theirs.
        assert_eq!(
            encoded,
            "v1 node1.test.com:8443 node2.test.com:8443 1800000000 \
             q9ucSRRgNyZQ4YwmigcrU7BL/FU5ObEeBG4BkeX2BxM+vIkUwfIYTFYmB3Yf1ySUlc3h/BHMqm/lcG8KOqcIDg=="
        );
        // A gRPC header value has to be printable ASCII.
        assert!(encoded.chars().all(|c| c.is_ascii_graphic() || c == ' '));

        let decoded = PeerAuthToken::from_str(&encoded).unwrap();
        assert_eq!(decoded, token);
        assert_eq!(
            decoded.verify(&public_key, CHAIN_ID, &receiver, NOW, MAX_SKEW),
            Ok(())
        );
    }

    #[test]
    fn rejects_token_made_for_another_node() {
        let (token, public_key, receiver) = token();
        let (other, _) = test_node_id_and_signer(3);
        assert_eq!(
            token.verify(&public_key, CHAIN_ID, &other.responder_id, NOW, MAX_SKEW),
            Err(PeerAuthError::WrongReceiver(receiver))
        );
    }

    #[test]
    fn rejects_other_chain_id() {
        let (token, public_key, receiver) = token();
        assert_eq!(
            token.verify(&public_key, "other", &receiver, NOW, MAX_SKEW),
            Err(PeerAuthError::BadSignature)
        );
    }

    #[test]
    fn rejects_other_key() {
        let (token, _, receiver) = token();
        let (other, _) = test_node_id_and_signer(3);
        assert_eq!(
            token.verify(&other.public_key, CHAIN_ID, &receiver, NOW, MAX_SKEW),
            Err(PeerAuthError::BadSignature)
        );
    }

    #[test]
    fn rejects_changed_fields() {
        let (token, public_key, receiver) = token();
        let (other, _) = test_node_id_and_signer(3);

        // Another node cannot put its name on our token.
        let mut renamed = token.clone();
        renamed.sender = other.responder_id.clone();
        assert_eq!(
            renamed.verify(&public_key, CHAIN_ID, &receiver, NOW, MAX_SKEW),
            Err(PeerAuthError::BadSignature)
        );

        // A token cannot be pointed at another node.
        let mut redirected = token.clone();
        redirected.receiver = other.responder_id.clone();
        assert_eq!(
            redirected.verify(&public_key, CHAIN_ID, &other.responder_id, NOW, MAX_SKEW),
            Err(PeerAuthError::BadSignature)
        );

        // An old token cannot be made new.
        let later = NOW + Duration::from_secs(3600);
        let mut refreshed = token;
        refreshed.timestamp = later.as_secs();
        assert_eq!(
            refreshed.verify(&public_key, CHAIN_ID, &receiver, later, MAX_SKEW),
            Err(PeerAuthError::BadSignature)
        );
    }

    #[test]
    fn accepts_time_within_max_skew_only() {
        let (token, public_key, receiver) = token();
        let made_at = NOW.as_secs();
        let one_second = Duration::from_secs(1);

        for now in [NOW - MAX_SKEW, NOW + MAX_SKEW] {
            assert_eq!(
                token.verify(&public_key, CHAIN_ID, &receiver, now, MAX_SKEW),
                Ok(())
            );
        }

        // Our clock is behind the sender's, or the token is old.
        for now in [NOW - MAX_SKEW - one_second, NOW + MAX_SKEW + one_second] {
            assert_eq!(
                token.verify(&public_key, CHAIN_ID, &receiver, now, MAX_SKEW),
                Err(PeerAuthError::ClockSkew(made_at, now.as_secs()))
            );
        }
    }

    #[test]
    fn rejects_malformed_encodings() {
        let (token, _, _) = token();
        let encoded = token.to_string();
        let fields: Vec<&str> = encoded.split(' ').collect();
        assert_eq!(fields.len(), 5);

        let with_field = |index: usize, value: &str| {
            let mut fields = fields.clone();
            fields[index] = value;
            fields.join(" ")
        };

        let malformed = [
            String::new(),
            "v1".to_string(),
            // A field is missing, or there is one too many.
            fields[..4].join(" "),
            format!("{encoded} extra"),
            format!("{encoded} "),
            encoded.replacen(' ', "  ", 1),
            with_field(0, "v2"),
            // Responder IDs have a colon.
            with_field(1, "node1"),
            with_field(2, "node2"),
            with_field(3, "-1"),
            with_field(3, "soon"),
            with_field(4, "not base64!"),
            // Valid base64 of the wrong length.
            with_field(4, "AAAA"),
        ];
        for src in malformed {
            assert_eq!(
                PeerAuthToken::from_str(&src),
                Err(PeerAuthError::Malformed),
                "{src:?}"
            );
        }
    }

    #[test]
    fn does_not_sign_responder_ids_that_cannot_be_encoded() {
        let (sender, signer) = test_node_id_and_signer(1);
        let (receiver, _) = test_node_id_and_signer(2);

        for bad in ["", "node1", "node 1:8443", "node1:8443\n", "nöde1:8443"] {
            let bad = ResponderId(bad.to_string());
            assert_eq!(
                PeerAuthToken::sign(&signer, CHAIN_ID, &bad, &receiver.responder_id, NOW),
                Err(PeerAuthError::InvalidResponderId(bad.clone()))
            );
            assert_eq!(
                PeerAuthToken::sign(&signer, CHAIN_ID, &sender.responder_id, &bad, NOW),
                Err(PeerAuthError::InvalidResponderId(bad))
            );
        }
    }
}
