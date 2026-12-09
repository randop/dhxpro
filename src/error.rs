use std::path::PathBuf;

use thiserror::Error;

/// Top-level error type. Runtime code returns typed errors; no code path is
/// allowed to panic on malformed packets, configuration or storage failures.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// A configuration file failed semantic validation.
    #[error("configuration error: {0}")]
    Config(String),

    /// The configuration file could not be read from disk.
    #[error("failed to read configuration {path}: {source}")]
    ConfigIo {
        /// Path of the configuration file.
        path: PathBuf,
        /// Underlying filesystem error.
        #[source]
        source: std::io::Error,
    },

    /// The configuration file is not valid YAML.
    #[error("failed to parse configuration {path}: {source}")]
    ConfigParse {
        /// Path of the configuration file.
        path: PathBuf,
        /// Underlying YAML parser error.
        #[source]
        source: yaml_serde::Error,
    },

    /// `FeOxDB` returned a storage error.
    #[error("storage error: {0}")]
    Storage(#[from] feoxdb::FeoxError),

    /// The store is unhealthy; state mutations are refused until it recovers.
    #[error("storage is unhealthy; refusing new state mutations: {0}")]
    StorageUnhealthy(String),

    /// Another `dhxpro` or `dhxtool` process holds the store lock.
    #[error("another dhxpro or dhxtool process holds the store lock {0}")]
    StoreLocked(PathBuf),

    /// The local control channel reported an error.
    #[error("control channel error: {0}")]
    Control(String),

    /// A message on the control channel violated the protocol.
    #[error("control protocol error: {0}")]
    ControlProtocol(String),

    /// The operation was cancelled while in progress.
    #[error("operation cancelled")]
    Cancelled,

    /// The control socket is not accepting connections.
    #[error("the dhxpro control socket {0:?} is not available; is the service running?")]
    ControlUnavailable(PathBuf),

    /// An error reported by the running dhxpro process over the control
    /// channel. The message is already operator-facing.
    #[error("{0}")]
    Remote(String),

    /// The client-supplied MAC address text is not a valid address.
    #[error("invalid MAC address {input:?}: {reason}")]
    Mac {
        /// The rejected input text.
        input: String,
        /// Why the input was rejected.
        reason: String,
    },

    /// A `DHCPv4` packet violated the protocol.
    #[error("protocol error: {0}")]
    Protocol(String),

    /// A network operation failed.
    #[error("network error: {0}")]
    Net(String),

    /// `io_uring` is unavailable on this host.
    #[error("io_uring is required for DHCP networking but is unavailable: {0}")]
    IoUringUnavailable(String),

    /// A generic I/O error.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// No free address is available in the subnet.
    #[error("no free address available in subnet {0}")]
    Exhausted(String),

    /// The client's request does not match durable lease/reservation state.
    /// This is a protocol-level rejection (eligible for DHCPNAK), not a
    /// storage failure.
    #[error("lease validation failed: {0}")]
    LeaseInvalid(String),

    /// A state-layer invariant was violated.
    #[error("state error: {0}")]
    State(String),

    /// An error that does not fit any other variant.
    #[error("{0}")]
    Other(String),
}

/// `Result` specialized to this crate's `Error` enum.
pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// Builds a [`Error::Config`] from any message-like value.
    pub fn config(message: impl Into<String>) -> Self {
        Error::Config(message.into())
    }

    /// Builds a [`Error::State`] from any message-like value.
    pub fn state(message: impl Into<String>) -> Self {
        Error::State(message.into())
    }

    /// Builds a [`Error::Net`] from any message-like value.
    pub fn net(message: impl Into<String>) -> Self {
        Error::Net(message.into())
    }

    /// Builds a [`Error::Control`] from any message-like value.
    pub fn control(message: impl Into<String>) -> Self {
        Error::Control(message.into())
    }

    /// Builds a [`Error::ControlProtocol`] from any message-like value.
    pub fn control_protocol(message: impl Into<String>) -> Self {
        Error::ControlProtocol(message.into())
    }

    /// Builds a [`Error::Protocol`] from any message-like value.
    pub fn protocol(message: impl Into<String>) -> Self {
        Error::Protocol(message.into())
    }

    /// Builds a [`Error::LeaseInvalid`] from any message-like value.
    pub fn lease_invalid(message: impl Into<String>) -> Self {
        Error::LeaseInvalid(message.into())
    }

    /// True for failures that must never be answered with a DHCPNAK because
    /// the server cannot prove the client's request is invalid.
    pub fn is_storage_failure(&self) -> bool {
        matches!(
            self,
            Error::Storage(_) | Error::StorageUnhealthy(_) | Error::StoreLocked(_) | Error::Io(_)
        )
    }
}
