// Copyright (c) 2026 The MobileCoin Foundation

//! Checks the peer authentication tokens that come with calls to the peer
//! port, to tell which of our peers a call is from.

use crate::counters::{PeerAuthMetrics, PEER_AUTH_METRICS};
use displaydoc::Display;
use grpcio::{Metadata, MetadataBuilder, RpcContext, RpcStatus, RpcStatusCode};
use mc_common::{
    logger::{log, Logger},
    time::TimeProvider,
    HashMap, NodeID, ResponderId,
};
use mc_consensus_service_config::PeerAuthMode;
use mc_crypto_keys::Ed25519Public;
use mc_peers::{PeerAuthError, PeerAuthToken, PEER_AUTH_HEADER};
use mc_util_grpc::{Authenticator, AuthenticatorError, BasicCredentials, ANONYMOUS_USER};
use std::{str::FromStr, time::Duration};

/// Why a call is not authenticated as coming from one of our peers.
#[derive(Clone, Debug, Display, Eq, PartialEq)]
pub enum PeerAuthFailure {
    /// No peer authentication token
    Missing,

    /// Malformed peer authentication token
    Malformed,

    /// Peer authentication token was made for {0}
    WrongReceiver(ResponderId),

    /// Peer authentication token is from {0}, which is not one of our peers
    UnknownPeer(ResponderId),

    /// Peer authentication token was made at {0}, too far from our time {1}
    ClockSkew(u64, u64),

    /// Our time is not known, so no peer authentication token can be checked
    ClockUnavailable,

    /// Invalid peer authentication token signature
    BadSignature,

    /// Call names {claimed} as its sender, but its peer authentication token is
    /// from {authenticated}
    SenderMismatch {
        /// The sender the request names.
        claimed: ResponderId,
        /// The peer whose token came with the call.
        authenticated: ResponderId,
    },
}

impl PeerAuthFailure {
    /// A short name for the kind of failure, used as the `reason` label of the
    /// failures metric.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Malformed => "malformed",
            Self::WrongReceiver(_) => "wrong_receiver",
            Self::UnknownPeer(_) => "unknown_peer",
            Self::ClockSkew(_, _) => "clock_skew",
            Self::ClockUnavailable => "clock_unavailable",
            Self::BadSignature => "bad_signature",
            Self::SenderMismatch { .. } => "sender_mismatch",
        }
    }
}

impl From<PeerAuthError> for PeerAuthFailure {
    fn from(src: PeerAuthError) -> Self {
        match src {
            PeerAuthError::WrongReceiver(receiver) => Self::WrongReceiver(receiver),
            PeerAuthError::ClockSkew(made_at, now) => Self::ClockSkew(made_at, now),
            PeerAuthError::BadSignature => Self::BadSignature,
            // The other errors come from making a token, not from parsing or verifying
            // one.
            PeerAuthError::Malformed
            | PeerAuthError::InvalidResponderId(_)
            | PeerAuthError::Signing => Self::Malformed,
        }
    }
}

impl From<PeerAuthFailure> for RpcStatus {
    fn from(src: PeerAuthFailure) -> Self {
        RpcStatus::with_message(
            RpcStatusCode::UNAUTHENTICATED,
            format!("Peer authentication failed: {src}"),
        )
    }
}

/// Tells which of our peers a call to the peer port is from, by the peer
/// authentication token sent with it.
pub struct PeerAuthenticator {
    /// What to do with tokens.
    mode: PeerAuthMode,

    /// The chain ID of the network we are part of.
    chain_id: String,

    /// Our responder ID. A token has to be made for it.
    local_responder_id: ResponderId,

    /// The message signing key of each of our peers.
    peer_keys: HashMap<ResponderId, Ed25519Public>,

    /// How far the time a token was made at may be from our time, in either
    /// direction.
    max_clock_skew: Duration,

    /// Tells our time, as a duration since the unix epoch, when it is known.
    now: Box<dyn Fn() -> Option<Duration> + Send + Sync>,

    /// Counts the outcome of each check.
    metrics: PeerAuthMetrics,

    /// Logger.
    logger: Logger,
}

impl PeerAuthenticator {
    /// Create a PeerAuthenticator.
    ///
    /// # Arguments
    /// * `mode` - What to do with tokens.
    /// * `chain_id` - The chain ID of the network we are part of.
    /// * `local_responder_id` - Our responder ID.
    /// * `peers` - The nodes that may call us.
    /// * `max_clock_skew` - How far the time a token was made at may be from
    ///   our time, in either direction.
    /// * `time_provider` - Tells our time.
    /// * `logger` - Logger.
    pub fn new(
        mode: PeerAuthMode,
        chain_id: String,
        local_responder_id: ResponderId,
        peers: impl IntoIterator<Item = NodeID>,
        max_clock_skew: Duration,
        time_provider: impl TimeProvider + 'static,
        logger: Logger,
    ) -> Self {
        let authenticator = Self {
            mode,
            chain_id,
            local_responder_id,
            peer_keys: peers
                .into_iter()
                .map(|node_id| (node_id.responder_id, node_id.public_key))
                .collect(),
            max_clock_skew,
            now: Box::new(move || time_provider.since_epoch().ok()),
            metrics: PEER_AUTH_METRICS.clone(),
            logger,
        };
        authenticator.track_peers();
        authenticator
    }

    /// Count into the given metrics, not into the ones the node exports.
    #[cfg(test)]
    pub(crate) fn with_metrics(mut self, metrics: PeerAuthMetrics) -> Self {
        self.metrics = metrics;
        self.track_peers();
        self
    }

    /// Start the count of successes of each of our peers at zero, so that a
    /// peer that does not send valid tokens shows up as a zero, and not as a
    /// missing count. When tokens are not looked at there is nothing to count.
    fn track_peers(&self) {
        if self.mode != PeerAuthMode::Off {
            for peer in self.peer_keys.keys() {
                self.metrics.track_peer(&peer.0);
            }
        }
    }

    /// Tell which peer a call is from.
    ///
    /// # Returns
    /// * `Ok(Some(peer))` - The call came with a valid token from `peer`.
    /// * `Ok(None)` - The call is not authenticated, and is let through.
    /// * `Err(status)` - The call is not authenticated, and is to be rejected
    ///   with `status`.
    pub fn authenticate_peer(&self, ctx: &RpcContext) -> Result<Option<ResponderId>, RpcStatus> {
        Ok(self.authenticate_headers(ctx.request_headers())?)
    }

    /// Tell which peer a call with the given request headers is from. See
    /// [Self::authenticate_peer].
    pub fn authenticate_headers(
        &self,
        headers: &Metadata,
    ) -> Result<Option<ResponderId>, PeerAuthFailure> {
        if self.mode == PeerAuthMode::Off {
            return Ok(None);
        }

        match self.verified_sender(headers) {
            Ok(sender) => {
                self.metrics.inc_success(&sender.0);
                Ok(Some(sender))
            }
            Err(failure) => self.failed(failure).map(|()| None),
        }
    }

    /// Check a call whose request names its sender against the peer it was
    /// authenticated as.
    ///
    /// # Arguments
    /// * `authenticated` - What [Self::authenticate_peer] returned for the
    ///   call. When it is `None` there is nothing to check.
    /// * `claimed` - The sender the request names.
    pub fn check_sender(
        &self,
        authenticated: Option<&ResponderId>,
        claimed: &ResponderId,
    ) -> Result<(), PeerAuthFailure> {
        match authenticated {
            Some(authenticated) if authenticated != claimed => {
                self.failed(PeerAuthFailure::SenderMismatch {
                    claimed: claimed.clone(),
                    authenticated: authenticated.clone(),
                })
            }
            _ => Ok(()),
        }
    }

    /// The peer whose valid token is in the given request headers.
    ///
    /// The checks are ordered by cost. Only a token that is made for us, names
    /// one of our peers and has an acceptable timestamp gets its signature
    /// verified.
    fn verified_sender(&self, headers: &Metadata) -> Result<ResponderId, PeerAuthFailure> {
        let (_name, header) = headers
            .iter()
            .find(|(name, _value)| name.eq_ignore_ascii_case(PEER_AUTH_HEADER))
            .ok_or(PeerAuthFailure::Missing)?;
        let token = std::str::from_utf8(header)
            .ok()
            .and_then(|header| PeerAuthToken::from_str(header).ok())
            .ok_or(PeerAuthFailure::Malformed)?;

        if token.receiver() != &self.local_responder_id {
            return Err(PeerAuthFailure::WrongReceiver(token.receiver().clone()));
        }

        // Accepted disclosure: under `Enforce` the caller is told why its call is
        // rejected, so anyone who can reach the peer port can find out whether a
        // responder ID is one of our peers. They send a token that names it as the
        // sender and us as the receiver, with any signature, and see whether the
        // answer is this failure or a later one. It works every time and needs no
        // key. It is accepted because the peer list is not secret, and because the
        // reason is what lets a rejected peer's operator see what to fix. A clock
        // skew failure likewise tells the caller our time, to the second.
        let public_key = self
            .peer_keys
            .get(token.sender())
            .ok_or_else(|| PeerAuthFailure::UnknownPeer(token.sender().clone()))?;

        // Accepted disclosure: under `Enforce` this tells a caller that names one of
        // our peers that our clock cannot be read. It needs our system clock to be
        // set before 1970, which is not expected to happen.
        let now = (self.now)().ok_or(PeerAuthFailure::ClockUnavailable)?;
        token.verify(
            public_key,
            &self.chain_id,
            &self.local_responder_id,
            now,
            self.max_clock_skew,
        )?;

        Ok(token.sender().clone())
    }

    /// Count a failure, and decide whether the call it happened in is
    /// rejected for it.
    fn failed(&self, failure: PeerAuthFailure) -> Result<(), PeerAuthFailure> {
        self.metrics.inc_failure(failure.reason());
        log::debug!(self.logger, "Peer authentication failed: {failure}");

        match self.mode {
            PeerAuthMode::Enforce => Err(failure),
            PeerAuthMode::Off | PeerAuthMode::Log => Ok(()),
        }
    }
}

/// Lets the services that take an [Authenticator] check peer authentication
/// tokens. The user name of an authenticated call is the responder ID of the
/// peer it is from, and [ANONYMOUS_USER] stands for a call that is not
/// authenticated and is let through.
impl Authenticator for PeerAuthenticator {
    /// Peers do not authenticate with credentials, so this is a call without
    /// a token.
    fn authenticate(
        &self,
        _maybe_credentials: Option<BasicCredentials>,
    ) -> Result<String, AuthenticatorError> {
        self.authenticate_metadata(&MetadataBuilder::new().build())
    }

    fn authenticate_metadata(&self, metadata: &Metadata) -> Result<String, AuthenticatorError> {
        match self.authenticate_headers(metadata) {
            Ok(Some(sender)) => Ok(sender.to_string()),
            Ok(None) => Ok(ANONYMOUS_USER.to_owned()),
            Err(failure) => Err(AuthenticatorError::Other(failure.to_string())),
        }
    }
}

/// Helpers for the tests of the services that use a [PeerAuthenticator].
#[cfg(test)]
pub(crate) mod test_utils {
    use super::*;
    use grpcio::CallOption;
    use mc_common::time::SystemTimeProvider;
    use mc_crypto_keys::Ed25519Pair;
    use mc_peers_test_utils::test_node_id_and_signer;
    use std::sync::Arc;

    pub const CHAIN_ID: &str = "test";

    /// The responder ID of the node the authenticator is for.
    pub fn local_responder_id() -> ResponderId {
        test_node_id_and_signer(1).0.responder_id
    }

    /// An authenticator for a node with the given peers, and the metrics it
    /// counts into.
    pub fn peer_authenticator(
        mode: PeerAuthMode,
        peers: impl IntoIterator<Item = NodeID>,
        logger: &Logger,
    ) -> (Arc<PeerAuthenticator>, PeerAuthMetrics) {
        let metrics = PeerAuthMetrics::new();
        let authenticator = PeerAuthenticator::new(
            mode,
            CHAIN_ID.to_string(),
            local_responder_id(),
            peers,
            Duration::from_secs(300),
            SystemTimeProvider,
            logger.clone(),
        )
        .with_metrics(metrics.clone());
        (Arc::new(authenticator), metrics)
    }

    /// The options of a call that comes with a token in the name of `sender`,
    /// made now for the node the authenticator is for and signed with
    /// `signer`.
    pub fn call_option_with_token(signer: &Ed25519Pair, sender: &ResponderId) -> CallOption {
        let now = SystemTimeProvider.since_epoch().unwrap();
        let token =
            PeerAuthToken::sign(signer, CHAIN_ID, sender, &local_responder_id(), now).unwrap();
        let mut builder = MetadataBuilder::new();
        builder
            .add_str(PEER_AUTH_HEADER, &token.to_string())
            .unwrap();
        CallOption::default().headers(builder.build())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mc_common::{
        logger::{create_test_logger, test_with_logger},
        time::MockTimeProvider,
    };
    use mc_crypto_keys::Ed25519Pair;
    use mc_peers_test_utils::test_node_id_and_signer;
    use yare::parameterized;

    const CHAIN_ID: &str = "test";
    const NOW: Duration = Duration::from_secs(1_800_000_000);
    const MAX_CLOCK_SKEW: Duration = Duration::from_secs(300);
    const TOO_OLD: Duration = Duration::from_secs(NOW.as_secs() - MAX_CLOCK_SKEW.as_secs() - 1);
    const TOO_NEW: Duration = Duration::from_secs(NOW.as_secs() + MAX_CLOCK_SKEW.as_secs() + 1);
    const MODES: [PeerAuthMode; 3] = [PeerAuthMode::Off, PeerAuthMode::Log, PeerAuthMode::Enforce];
    const REASONS: [&str; 8] = [
        "missing",
        "malformed",
        "wrong_receiver",
        "unknown_peer",
        "clock_skew",
        "clock_unavailable",
        "bad_signature",
        "sender_mismatch",
    ];

    /// We are node 1.
    fn local() -> ResponderId {
        test_node_id_and_signer(1).0.responder_id
    }

    /// The responder ID and the key of a node. Nodes 2 and 3 are our peers.
    /// Node 4 is not.
    fn peer(node_id: u32) -> (ResponderId, Ed25519Pair) {
        let (node_id, signer) = test_node_id_and_signer(node_id);
        (node_id.responder_id, signer)
    }

    /// An authenticator for node 1 at time `NOW`, and the metrics it counts
    /// into.
    fn authenticator(mode: PeerAuthMode, logger: &Logger) -> (PeerAuthenticator, PeerAuthMetrics) {
        let time_provider = MockTimeProvider::default();
        time_provider.set_cur_since_epoch(NOW);
        let metrics = PeerAuthMetrics::new();
        let authenticator = PeerAuthenticator::new(
            mode,
            CHAIN_ID.to_string(),
            local(),
            [test_node_id_and_signer(2).0, test_node_id_and_signer(3).0],
            MAX_CLOCK_SKEW,
            time_provider,
            logger.clone(),
        )
        .with_metrics(metrics.clone());
        (authenticator, metrics)
    }

    /// The headers of a call that comes with the given token.
    fn headers(token: &str) -> Metadata {
        headers_with(PEER_AUTH_HEADER, token)
    }

    /// The headers of a call that has one header.
    fn headers_with(name: &str, value: &str) -> Metadata {
        let mut builder = MetadataBuilder::new();
        builder.add_str(name, value).unwrap();
        builder.build()
    }

    /// A token signed with `signer`.
    fn token(
        signer: &Ed25519Pair,
        chain_id: &str,
        sender: &ResponderId,
        receiver: &ResponderId,
        made_at: Duration,
    ) -> String {
        PeerAuthToken::sign(signer, chain_id, sender, receiver, made_at)
            .unwrap()
            .to_string()
    }

    /// A valid token from one of our peers to us.
    fn valid_token(node_id: u32) -> String {
        let (sender, signer) = peer(node_id);
        token(&signer, CHAIN_ID, &sender, &local(), NOW)
    }

    /// The headers of a call that comes with a token in the name of node
    /// `sender` for node `receiver`, signed with the key of node `signer`.
    fn signed_token(
        signer: u32,
        sender: u32,
        chain_id: &str,
        receiver: u32,
        made_at: Duration,
    ) -> Metadata {
        headers(&token(
            &peer(signer).1,
            chain_id,
            &peer(sender).0,
            &peer(receiver).0,
            made_at,
        ))
    }

    fn total_failures(metrics: &PeerAuthMetrics) -> u64 {
        REASONS.iter().map(|reason| metrics.failures(reason)).sum()
    }

    #[test_with_logger]
    fn valid_token_names_the_peer(logger: Logger) {
        let (sender, _) = peer(2);
        let (other_peer, _) = peer(3);

        for mode in [PeerAuthMode::Log, PeerAuthMode::Enforce] {
            let (authenticator, metrics) = authenticator(mode, &logger);
            assert_eq!(
                authenticator.authenticate_headers(&headers(&valid_token(2))),
                Ok(Some(sender.clone())),
                "{mode:?}"
            );
            assert_eq!(metrics.successes(&sender.0), 1, "{mode:?}");
            assert_eq!(metrics.successes(&other_peer.0), 0, "{mode:?}");
            assert_eq!(total_failures(&metrics), 0, "{mode:?}");
        }
    }

    #[test_with_logger]
    // Before any call, each peer has a count of successes, at zero.
    fn peers_are_counted_from_zero(logger: Logger) {
        let (peer_2, _) = peer(2);
        let (peer_3, _) = peer(3);

        for mode in [PeerAuthMode::Log, PeerAuthMode::Enforce] {
            let (_authenticator, metrics) = authenticator(mode, &logger);
            assert_eq!(
                metrics.tracked_peers(),
                [peer_2.to_string(), peer_3.to_string()],
                "{mode:?}"
            );
            assert_eq!(metrics.successes(&peer_2.0), 0, "{mode:?}");
        }

        let (_authenticator, metrics) = authenticator(PeerAuthMode::Off, &logger);
        assert!(metrics.tracked_peers().is_empty());
    }

    #[test_with_logger]
    fn off_does_not_look_at_tokens(logger: Logger) {
        let (sender, _) = peer(2);
        let (authenticator, metrics) = authenticator(PeerAuthMode::Off, &logger);

        for headers in [
            headers(&valid_token(2)),
            headers("junk"),
            MetadataBuilder::new().build(),
        ] {
            assert_eq!(authenticator.authenticate_headers(&headers), Ok(None));
        }
        assert_eq!(metrics.successes(&sender.0), 0);
        assert_eq!(total_failures(&metrics), 0);
    }

    #[parameterized(
        no_headers = { MetadataBuilder::new().build(), PeerAuthFailure::Missing },
        // The token has to be in its own header.
        token_in_another_header = {
            headers_with("authorization", &valid_token(2)),
            PeerAuthFailure::Missing,
        },
        junk = { headers("junk"), PeerAuthFailure::Malformed },
        extra_field = {
            headers(&format!("{} extra", valid_token(2))),
            PeerAuthFailure::Malformed,
        },
        // A token one of our peers made for another node.
        made_for_another_node = {
            signed_token(2, 2, CHAIN_ID, 3, NOW),
            PeerAuthFailure::WrongReceiver(peer(3).0),
        },
        // A correctly signed token from a node that is not our peer.
        from_a_stranger = {
            signed_token(4, 4, CHAIN_ID, 1, NOW),
            PeerAuthFailure::UnknownPeer(peer(4).0),
        },
        too_old = {
            signed_token(2, 2, CHAIN_ID, 1, TOO_OLD),
            PeerAuthFailure::ClockSkew(TOO_OLD.as_secs(), NOW.as_secs()),
        },
        too_new = {
            signed_token(2, 2, CHAIN_ID, 1, TOO_NEW),
            PeerAuthFailure::ClockSkew(TOO_NEW.as_secs(), NOW.as_secs()),
        },
        // A token in a peer's name, signed with a key that is not that peer's.
        signed_by_a_stranger = {
            signed_token(4, 2, CHAIN_ID, 1, NOW),
            PeerAuthFailure::BadSignature,
        },
        signed_by_another_peer = {
            signed_token(3, 2, CHAIN_ID, 1, NOW),
            PeerAuthFailure::BadSignature,
        },
        // A token made for a network with another chain ID.
        other_chain_id = {
            signed_token(2, 2, "other", 1, NOW),
            PeerAuthFailure::BadSignature,
        },
    )]
    fn failures_are_counted_and_rejected_only_when_enforcing(
        headers: Metadata,
        failure: PeerAuthFailure,
    ) {
        let logger =
            create_test_logger("failures_are_counted_and_rejected_only_when_enforcing".to_string());
        let reason = failure.reason();

        let (enforce, metrics) = authenticator(PeerAuthMode::Enforce, &logger);
        assert_eq!(enforce.authenticate_headers(&headers), Err(failure));
        assert_eq!(metrics.failures(reason), 1);
        assert_eq!(total_failures(&metrics), 1);

        let (log, metrics) = authenticator(PeerAuthMode::Log, &logger);
        assert_eq!(log.authenticate_headers(&headers), Ok(None));
        assert_eq!(metrics.failures(reason), 1);
        assert_eq!(total_failures(&metrics), 1);

        let (off, metrics) = authenticator(PeerAuthMode::Off, &logger);
        assert_eq!(off.authenticate_headers(&headers), Ok(None));
        assert_eq!(total_failures(&metrics), 0);

        // No mode counts a failure as a success.
        for metrics in [enforce.metrics, log.metrics, off.metrics] {
            for node_id in [2, 3, 4] {
                assert_eq!(metrics.successes(&peer(node_id).0 .0), 0);
            }
        }
    }

    /// A clock that cannot be read.
    #[derive(Clone)]
    struct FailingTimeProvider;

    impl TimeProvider for FailingTimeProvider {
        type Error = String;

        fn since_epoch(&self) -> Result<Duration, Self::Error> {
            Err("no clock".to_string())
        }
    }

    #[test_with_logger]
    // Without our time no token is accepted, whatever time it was made at.
    fn no_token_is_valid_when_our_time_is_unknown(logger: Logger) {
        let (sender, signer) = peer(2);

        for made_at in [Duration::ZERO, NOW] {
            let call = headers(&token(&signer, CHAIN_ID, &sender, &local(), made_at));

            for mode in [PeerAuthMode::Log, PeerAuthMode::Enforce] {
                let metrics = PeerAuthMetrics::new();
                let authenticator = PeerAuthenticator::new(
                    mode,
                    CHAIN_ID.to_string(),
                    local(),
                    [test_node_id_and_signer(2).0],
                    MAX_CLOCK_SKEW,
                    FailingTimeProvider,
                    logger.clone(),
                )
                .with_metrics(metrics.clone());

                let expected = match mode {
                    PeerAuthMode::Enforce => Err(PeerAuthFailure::ClockUnavailable),
                    PeerAuthMode::Off | PeerAuthMode::Log => Ok(None),
                };
                assert_eq!(
                    authenticator.authenticate_headers(&call),
                    expected,
                    "{mode:?} {made_at:?}"
                );
                assert_eq!(metrics.failures("clock_unavailable"), 1, "{mode:?}");
                assert_eq!(total_failures(&metrics), 1, "{mode:?}");
                assert_eq!(metrics.successes(&sender.0), 0, "{mode:?}");
            }
        }
    }

    #[test_with_logger]
    fn check_sender_compares_only_authenticated_calls(logger: Logger) {
        let (peer_2, _) = peer(2);
        let (peer_3, _) = peer(3);
        let mismatch = PeerAuthFailure::SenderMismatch {
            claimed: peer_3.clone(),
            authenticated: peer_2.clone(),
        };

        for mode in MODES {
            let (authenticator, metrics) = authenticator(mode, &logger);

            // The request names the peer the call is from.
            assert_eq!(authenticator.check_sender(Some(&peer_2), &peer_2), Ok(()));
            // The call is not authenticated, so there is nothing to compare.
            assert_eq!(authenticator.check_sender(None, &peer_3), Ok(()));
            assert_eq!(total_failures(&metrics), 0, "{mode:?}");

            // The request names another peer than the call is from.
            let expected = match mode {
                PeerAuthMode::Enforce => Err(mismatch.clone()),
                PeerAuthMode::Off | PeerAuthMode::Log => Ok(()),
            };
            assert_eq!(
                authenticator.check_sender(Some(&peer_2), &peer_3),
                expected,
                "{mode:?}"
            );
            assert_eq!(metrics.failures("sender_mismatch"), 1, "{mode:?}");
            assert_eq!(total_failures(&metrics), 1, "{mode:?}");
        }
    }

    #[test_with_logger]
    fn works_as_an_authenticator(logger: Logger) {
        let (peer_2, _) = peer(2);
        let valid = headers(&valid_token(2));
        let no_headers = MetadataBuilder::new().build();

        let (enforce, metrics) = authenticator(PeerAuthMode::Enforce, &logger);
        assert_eq!(
            enforce.authenticate_metadata(&valid),
            Ok(peer_2.to_string())
        );
        assert_eq!(
            enforce.authenticate_metadata(&no_headers),
            Err(AuthenticatorError::Other(
                "No peer authentication token".to_string()
            ))
        );
        // Credentials are not a token.
        assert_eq!(
            enforce.authenticate(Some(BasicCredentials::new("user", "password"))),
            Err(AuthenticatorError::Other(
                "No peer authentication token".to_string()
            ))
        );
        assert_eq!(metrics.failures("missing"), 2);

        for mode in [PeerAuthMode::Off, PeerAuthMode::Log] {
            let (authenticator, _metrics) = authenticator(mode, &logger);
            assert_eq!(
                authenticator.authenticate_metadata(&no_headers),
                Ok(ANONYMOUS_USER.to_string()),
                "{mode:?}"
            );
            assert_eq!(
                authenticator.authenticate(None),
                Ok(ANONYMOUS_USER.to_string()),
                "{mode:?}"
            );
        }
    }

    #[test]
    fn failure_becomes_an_unauthenticated_status_with_the_reason() {
        let (stranger, _) = peer(4);
        let status = RpcStatus::from(PeerAuthFailure::UnknownPeer(stranger));
        assert_eq!(status.code(), RpcStatusCode::UNAUTHENTICATED);
        assert_eq!(
            status.message(),
            "Peer authentication failed: Peer authentication token is from node4.test.com:8443, \
             which is not one of our peers"
        );
    }
}
