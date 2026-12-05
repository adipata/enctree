//! The formats and wrappers compiled into this build, detection, and the
//! nesting of documents in documents.

use crate::core::{
    Confidence, Diagnostic, Document, Embedded, FormatId, NodeId, Origin, Severity, Source, Step,
    Value, WrapperId,
};
use crate::format::{self, ContentOverrides, DecodeOpts, Format};
use crate::wrap::{self, Transform};

/// One way of reading some bytes: an optional wrapper, then a format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    pub wrapper: Option<WrapperId>,
    pub format: FormatId,
    /// `Confidence::None` for a reading that detection did not propose.
    pub confidence: Confidence,
}

pub struct Registry {
    formats: Vec<Box<dyn Format>>,
    wrappers: Vec<Box<dyn Transform>>,
}

impl Registry {
    /// Everything built into this binary. Formats are compiled in by Cargo
    /// features; `raw` is always present.
    pub fn builtin() -> Self {
        let formats: Vec<Box<dyn Format>> = vec![
            #[cfg(feature = "ber")]
            Box::new(format::ber::Ber),
            #[cfg(feature = "pem")]
            Box::new(format::pem::Pem),
            Box::new(format::raw::Raw),
        ];
        Registry {
            formats,
            wrappers: vec![
                Box::new(wrap::hex::Hex),
                Box::new(wrap::base64::Base64),
                Box::new(wrap::base64::Base64Url),
            ],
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

    /// The format used when detection proposes nothing: the first one
    /// registered (`raw` if no other is compiled in).
    fn fallback(&self) -> &dyn Format {
        self.formats[0].as_ref()
    }

    /// `BER`, or `hex → BER`.
    pub fn describe(&self, candidate: &Candidate) -> String {
        let format = self.format(candidate.format).map_or("?", |f| f.name());
        match candidate.wrapper.and_then(|w| self.wrapper(w)) {
            Some(wrapper) => format!("{} → {format}", wrapper.name()),
            None => format.to_string(),
        }
    }

    /// Ranks the ways `bytes` could be read, best first. Readings with no
    /// confidence are left out; on a tie the unwrapped reading comes first,
    /// then wrappers in the order they are registered.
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
        // Stable sort keeps the order above on ties.
        candidates.sort_by_key(|c| std::cmp::Reverse(c.confidence));
        candidates
    }

    /// Every reading for the "decode as" dialogs: the detected ones in rank
    /// order, then all remaining combinations with no confidence.
    pub fn readings(&self, bytes: &[u8]) -> Vec<Candidate> {
        let mut all = self.detect(bytes);
        let wrappers = std::iter::once(None).chain(self.wrappers().map(|w| Some(w.id())));
        for wrapper in wrappers {
            for format in self.formats().filter(|f| f.selectable()) {
                let known = all
                    .iter()
                    .any(|c| c.wrapper == wrapper && c.format == format.id());
                if !known {
                    all.push(Candidate {
                        wrapper,
                        format: format.id(),
                        confidence: Confidence::None,
                    });
                }
            }
        }
        all
    }

    /// Opens a source with the best-ranked reading. Anything opens: input
    /// that matches nothing is decoded with the first format and shows up as
    /// a tree of diagnostics.
    pub fn open(&self, source: Source, opts: &DecodeOpts) -> Document {
        let candidate = self
            .detect(&source.bytes)
            .first()
            .copied()
            .unwrap_or(Candidate {
                wrapper: None,
                format: self.fallback().id(),
                confidence: Confidence::None,
            });
        self.open_as(source, &candidate, opts)
    }

    /// Opens a source with the given reading. A wrapper that does not apply
    /// to the bytes is reported as a diagnostic on the document.
    pub fn open_as(&self, source: Source, candidate: &Candidate, opts: &DecodeOpts) -> Document {
        let format = self
            .format(candidate.format)
            .unwrap_or_else(|| self.fallback());
        let mut doc = match candidate.wrapper {
            None => self.decode_layer(format, &source.bytes, opts, 0),
            // Wrapped text is a `raw` document whose one node carries the
            // decoded document.
            Some(_) => {
                let mut doc = format::raw::Raw.decode(&source.bytes, opts);
                if let Some(root) = doc.roots.first().copied()
                    && let Err(message) =
                        self.embed_at(&mut doc, root, candidate, Origin::Wrapper, opts, 0)
                {
                    let byte_range = 0..doc.buffer.len();
                    doc.nodes[root].diagnostics.push(Diagnostic {
                        severity: Severity::Error,
                        rule_id: "wrap.decode",
                        message,
                        node: Some(root),
                        byte_range,
                    });
                    doc.finish();
                }
                doc
            }
        };
        doc.source = source;
        doc
    }

    /// An empty, untitled document in the given format.
    pub fn new_document(&self, format: FormatId) -> Document {
        let mut doc = Document::new(format, Vec::new());
        doc.finish();
        doc
    }

    /// Formats a new file can be started in: those that have something to
    /// create at the top of a document.
    pub fn creatable(&self) -> Vec<&dyn Format> {
        self.formats()
            .filter(|f| !f.templates(&self.new_document(f.id()), None).is_empty())
            .collect()
    }

    /// Decodes bytes that are about to become part of a layer `depth`
    /// documents down, with the documents nested in them.
    pub fn decode_fragment(
        &self,
        format: FormatId,
        bytes: &[u8],
        opts: &DecodeOpts,
        depth: usize,
    ) -> Option<Document> {
        Some(self.decode_layer(self.format(format)?, bytes, opts, depth))
    }

    /// Decodes one layer and the documents nested in it.
    fn decode_layer(
        &self,
        format: &dyn Format,
        bytes: &[u8],
        opts: &DecodeOpts,
        depth: usize,
    ) -> Document {
        let mut doc = format.decode(bytes, opts);
        if depth + 1 < opts.max_layers {
            self.expand(&mut doc, format, opts, depth);
        }
        doc
    }

    /// Attaches nested documents where the format points at them.
    fn expand(&self, doc: &mut Document, format: &dyn Format, opts: &DecodeOpts, depth: usize) {
        let sites = format.embed_sites(doc);
        if sites.is_empty() {
            return;
        }
        for site in sites {
            let node = doc.node(site.node);
            let skip = node.payload_skip();
            let payload = &doc.buffer[node.span.content()][skip..];
            match site.wrapper {
                // The host says how its content is encoded: always attach,
                // read as whatever the decoded bytes look most like.
                Some(wrapper) => {
                    let decoded = self.wrapper(wrapper).map(|w| w.decode(payload));
                    let inner = match decoded {
                        Some(Ok(bytes)) => {
                            let inner_format = self
                                .detect_direct(&bytes)
                                .unwrap_or_else(|| self.fallback());
                            Ok(self.decode_layer(inner_format, &bytes, opts, depth + 1))
                        }
                        Some(Err(e)) => Err(e.message),
                        None => Err(format!("no `{}` wrapper in this build", wrapper.0)),
                    };
                    match inner {
                        Ok(inner) => {
                            let style = self.wrapper(wrapper).map(|w| w.style(payload));
                            doc.nodes[site.node].embedded = Some(Embedded {
                                skip,
                                steps: vec![Step {
                                    wrapper,
                                    style: style.unwrap_or_default(),
                                }],
                                doc: Box::new(inner),
                                origin: Origin::Wrapper,
                            });
                        }
                        Err(message) => {
                            let byte_range = doc.nodes[site.node].span.content();
                            doc.nodes[site.node].diagnostics.push(Diagnostic {
                                severity: Severity::Error,
                                rule_id: "wrap.decode",
                                message,
                                node: Some(site.node),
                                byte_range,
                            });
                        }
                    }
                }
                // A guess: attach only what parses without a single error.
                None => {
                    let clean = self
                        .formats()
                        .filter(|f| f.selectable())
                        .find(|f| f.detect(payload) == Confidence::High);
                    if let Some(inner_format) = clean {
                        let inner = self.decode_layer(inner_format, payload, opts, depth + 1);
                        doc.nodes[site.node].embedded = Some(Embedded {
                            skip,
                            steps: Vec::new(),
                            doc: Box::new(inner),
                            origin: Origin::Suggested,
                        });
                    }
                }
            }
        }
        doc.finish();
    }

    /// Type of a node as shown in the tree.
    pub fn type_name(&self, layer: &Document, id: NodeId) -> String {
        match self.format(layer.format) {
            Some(format) => format.type_name(layer, id),
            None => "?".to_string(),
        }
    }

    /// What a host node carries, e.g. `BER` or `BER via Base64`.
    pub fn describe_embedded(&self, embedded: &Embedded) -> String {
        let mut text = self
            .format(embedded.doc.format)
            .map_or("?", |f| f.name())
            .to_string();
        for step in embedded.steps.iter().rev() {
            let name = self
                .wrapper(step.wrapper)
                .map_or(step.wrapper.0, |w| w.name());
            text.push_str(&format!(" via {name}"));
        }
        text
    }

    /// The best format for bytes read directly, without a wrapper.
    fn detect_direct(&self, bytes: &[u8]) -> Option<&dyn Format> {
        // The first of the highest confidence, in registration order.
        let mut best: Option<(&dyn Format, Confidence)> = None;
        for format in self.formats() {
            let confidence = format.detect(bytes);
            if confidence > best.map_or(Confidence::None, |(_, c)| c) {
                best = Some((format, confidence));
            }
        }
        best.map(|(f, _)| f)
    }

    /// Decodes the content of a node as a nested document, replacing any it
    /// already has. `doc` is the layer the node is in. Fails, leaving the
    /// node as it was, when the wrapper does not apply to the content or
    /// the node has children of its own.
    pub fn embed(
        &self,
        doc: &mut Document,
        node: NodeId,
        candidate: &Candidate,
        origin: Origin,
        opts: &DecodeOpts,
    ) -> Result<(), String> {
        // The layer limit guards automatic nesting; a reading the user asks
        // for is always tried, one layer at a time.
        self.embed_at(doc, node, candidate, origin, opts, 0)
    }

    fn embed_at(
        &self,
        doc: &mut Document,
        node: NodeId,
        candidate: &Candidate,
        origin: Origin,
        opts: &DecodeOpts,
        depth: usize,
    ) -> Result<(), String> {
        let host = doc.nodes.get(node).ok_or("no such node")?;
        if !host.children.is_empty() {
            return Err("the node has children; decode one of them instead".to_string());
        }
        let skip = host.payload_skip();
        let payload = doc.buffer[host.span.content()].get(skip..).unwrap_or(&[]);
        let format = self
            .format(candidate.format)
            .ok_or_else(|| format!("no `{}` format in this build", candidate.format.0))?;
        let (steps, inner) = match candidate.wrapper {
            Some(id) => {
                let wrapper = self
                    .wrapper(id)
                    .ok_or_else(|| format!("no `{}` wrapper in this build", id.0))?;
                let bytes = wrapper
                    .decode(payload)
                    .map_err(|e| format!("content is not {}: {}", wrapper.name(), e.message))?;
                let step = Step {
                    wrapper: id,
                    style: wrapper.style(payload),
                };
                (
                    vec![step],
                    self.decode_layer(format, &bytes, opts, depth + 1),
                )
            }
            None => (
                Vec::new(),
                self.decode_layer(format, payload, opts, depth + 1),
            ),
        };
        let host = &mut doc.nodes[node];
        // Text that carries a document is shown as such, not as hex.
        if !steps.is_empty() && host.value == Value::Bytes && origin == Origin::Wrapper {
            host.value = Value::Wrapped;
        }
        host.embedded = Some(Embedded {
            skip,
            steps,
            doc: Box::new(inner),
            origin,
        });
        doc.finish();
        Ok(())
    }

    /// Removes the nested document of a node. Returns whether there was one.
    pub fn unembed(&self, doc: &mut Document, node: NodeId) -> bool {
        let removed = doc.nodes.get(node).is_some_and(|n| n.embedded.is_some());
        if removed {
            doc.nodes[node].embedded = None;
            doc.finish();
        }
        removed
    }

    /// Writes a document back to bytes. An unmodified document gives the
    /// bytes it was decoded from, exactly.
    pub fn encode(&self, doc: &Document) -> Vec<u8> {
        self.encode_with(doc, false)
    }

    /// As [`encode`](Self::encode); with `fresh`, nothing is taken from the
    /// original bytes that can be produced from the tree: every header is
    /// rewritten, and every nested document is re-encoded and wrapped again
    /// in the recorded text layout. This is the path edits take.
    pub fn encode_with(&self, doc: &Document, fresh: bool) -> Vec<u8> {
        let mut overrides = ContentOverrides::new();
        for (id, node) in doc.live() {
            let Some(embedded) = &node.embedded else {
                continue;
            };
            if !(fresh || embedded.doc.is_dirty()) {
                continue;
            }
            let mut bytes = self.encode_with(&embedded.doc, fresh);
            for step in embedded.steps.iter().rev() {
                if let Some(wrapper) = self.wrapper(step.wrapper) {
                    bytes = wrapper.encode(&bytes, &step.style);
                }
            }
            let mut content = doc.content(id)[..embedded.skip].to_vec();
            content.append(&mut bytes);
            overrides.insert(id, content);
        }
        let mut out = Vec::with_capacity(doc.buffer.len());
        match self.format(doc.format) {
            Some(format) => format.encode(doc, &overrides, fresh, &mut out),
            None => out.extend_from_slice(&doc.buffer),
        }
        out
    }
}
