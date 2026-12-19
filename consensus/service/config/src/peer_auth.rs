// Copyright (c) 2026 The MobileCoin Foundation

//! Configuration of peer authentication.

/// What a node does with the peer authentication tokens of the calls it gets
/// on its peer port.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerAuthMode {
    /// Tokens are not looked at. Every call is let through.
    Off,

    /// Tokens are checked and the outcome is counted. Every call is let
    /// through.
    Log,

    /// Tokens are checked and the outcome is counted. A call without a valid
    /// token is rejected.
    Enforce,
}
