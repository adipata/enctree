//! The formats and wrappers compiled into this build, and detection.

use crate::core::{Confidence, Document, FormatId, Source, WrapperId};
use crate::format::{self, DecodeOpts, Format};
use crate::wrap::{self, Transform};

/// One way of reading a file: an optional wrapper, then a format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    pub wrapper: Option<WrapperId>,
    pub format: FormatId,
    pub confidence: Confidence,
}

pub struct Registry {
    formats: Vec<Box<dyn Format>>,
    wrappers: Vec<Box<dyn Transform>>,
}

impl Registry {
    /// Everything built into this binary.
    pub fn builtin() -> Self {
        Registry {
            formats: vec![Box::new(format::ber::Ber)],
            wrappers: vec![Box::new(wrap::hex::Hex)],
        }
    }

    pub fn formats(&self) -> impl Iterator<Item = &dyn Format> {
        self.formats.iter().map(|f| f.as_ref())
    }

    pub fn wrappers(&self) -> impl Iterator<Item = &dyn Transform> {
        self.wrappers.iter().map(|w| w.as_ref())
    }

    pub fn format(&self, id: FormatId) -> Option<&dyn Format> {
        self.formats().find(|f| f.id() == id)
    }

    pub fn wrapper(&self, id: WrapperId) -> Option<&dyn Transform> {
        self.wrappers().find(|w| w.id() == id)
    }

    /// Ranks the ways `bytes` could be read, best first. Candidates with no
    /// confidence are left out; on a tie the unwrapped reading comes first.
    pub fn detect(&self, bytes: &[u8]) -> Vec<Candidate> {
        let mut candidates = Vec::new();
        let mut rate = |wrapper: Option<WrapperId>, data: &[u8]| {
            for format in self.formats() {
                let confidence = format.detect(data);
                if confidence > Confidence::None {
                    candidates.push(Candidate {
                        wrapper,
                        format: format.id(),
                        confidence,
                    });
                }
            }
        };
        rate(None, bytes);
        for wrapper in self.wrappers() {
            if wrapper.detect(bytes) > Confidence::None
                && let Ok(decoded) = wrapper.decode(bytes)
            {
                rate(Some(wrapper.id()), &decoded);
            }
        }
        // Stable sort keeps the unwrapped reading ahead on ties.
        candidates.sort_by_key(|c| std::cmp::Reverse(c.confidence));
        candidates
    }

    /// Opens a source with the best-ranked reading. Anything opens: input
    /// that matches nothing is decoded with the first format and shows up as
    /// a tree of diagnostics.
    pub fn open(&self, source: Source, opts: &DecodeOpts) -> Document {
        let best = self.detect(&source.bytes).first().copied();
        let (wrapper, format) = match best {
            Some(c) => (c.wrapper, self.format(c.format)),
            None => (None, None),
        };
        let format = format.unwrap_or_else(|| self.formats[0].as_ref());
        let unwrapped = wrapper
            .and_then(|id| self.wrapper(id))
            .and_then(|w| w.decode(&source.bytes).ok());
        let mut doc = match &unwrapped {
            Some(bytes) => format.decode(bytes, opts),
            None => format.decode(&source.bytes, opts),
        };
        doc.wrapper = unwrapped.is_some().then_some(wrapper).flatten();
        doc.source = source;
        doc
    }
}
