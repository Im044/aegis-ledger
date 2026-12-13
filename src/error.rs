//! Domain error types for `aegis-ledger`.

use std::path::PathBuf;

/// Typed domain errors returned across `aegis-ledger` modules.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AegisError {
    /// I/O failure when reading inputs or writing outputs.
    #[error("i/o error at {path}: {source}")]
    Io {
        /// Path associated with the failing I/O operation.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// JSON or structured input parsing failure.
    #[error("parse error at {context}: {message}")]
    Parse {
        /// File path or logical line context.
        context: String,
        /// Human-readable parse error detail.
        message: String,
    },

    /// Domain invariant or schema validation error.
    #[error("validation error for {field}: {message}")]
    Validation {
        /// Field or newtype name that failed validation.
        field: &'static str,
        /// Reason validation failed.
        message: String,
    },

    /// Cryptographic hash-chain tampering or structural ledger corruption.
    #[error("ledger tampering detected at sequence {seq}: {reason}")]
    LedgerTamper {
        /// Zero-based sequence number of the offending ledger entry.
        seq: u64,
        /// Detailed mismatch or corruption explanation.
        reason: String,
    },

    /// Deterministic replay verification failed against the recorded ledger.
    #[error("replay verification mismatch at step {step}: {reason}")]
    ReplayMismatch {
        /// Pipeline step name where replay diverged.
        step: String,
        /// Detailed explanation of the divergence.
        reason: String,
    },

    /// External or local AI provider invocation failure.
    #[error("provider {provider} error: {message}")]
    Provider {
        /// Provider identifier (e.g., `ollama`, `gemini`, `openai-compat`).
        provider: &'static str,
        /// Failure detail.
        message: String,
    },

    /// Configuration or environment variable issue.
    #[error("configuration error: {message}")]
    Config {
        /// Description of the invalid or missing configuration.
        message: String,
    },
}

impl AegisError {
    /// Construct an [`AegisError::Io`] from a path and `std::io::Error`.
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }

    /// Construct an [`AegisError::Parse`] from context and message.
    pub fn parse(context: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Parse {
            context: context.into(),
            message: message.into(),
        }
    }

    /// Construct an [`AegisError::Validation`] for a named field.
    pub fn validation(field: &'static str, message: impl Into<String>) -> Self {
        Self::Validation {
            field,
            message: message.into(),
        }
    }
}
