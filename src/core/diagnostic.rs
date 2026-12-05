//! Diagnostics attached to nodes and documents.

use std::ops::Range;

use super::NodeId;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Info,
    Warning,
    Error,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Error => "error",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub severity: Severity,
    /// Rule set and rule, e.g. `ber.length`.
    pub rule_id: &'static str,
    pub message: String,
    pub node: Option<NodeId>,
    /// Bytes in the document buffer the diagnostic refers to.
    pub byte_range: Range<usize>,
}

impl Diagnostic {
    /// The rule set the diagnostic belongs to: `der` for `der.length`.
    pub fn rule_set(&self) -> &'static str {
        self.rule_id.split('.').next().unwrap_or(self.rule_id)
    }
}
