//! Input wrappers: how the bytes of a structure were carried in a file.

pub mod hex;

use crate::core::{Confidence, WrapperId};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct TransformError {
    pub message: String,
}

impl TransformError {
    pub fn new(message: impl Into<String>) -> Self {
        TransformError {
            message: message.into(),
        }
    }
}

/// A reversible text encoding of bytes.
pub trait Transform: Sync {
    fn id(&self) -> WrapperId;
    fn name(&self) -> &'static str;
    /// How likely it is that `text` is in this encoding.
    fn detect(&self, text: &[u8]) -> Confidence;
    fn decode(&self, text: &[u8]) -> Result<Vec<u8>, TransformError>;
    fn encode(&self, bytes: &[u8]) -> Vec<u8>;
}
