//! The formats and wrappers compiled into this build, detection, and the
//! nesting of documents in documents.

use std::collections::{HashMap, HashSet};

use crate::core::{
    Confidence, Diagnostic, Document, Embedded, FormatId, Hint, InterpChoice, NodeId, Origin,
    Severity, Source, Step, Value, WrapperId,
};
use crate::format::{self, ContentOverrides, DecodeOpts, EmbedSite, Format, Template};
use crate::interpret::{self, Interpreter, Kind, Notes, SIGNATURE_RULE};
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
    interpreters: Vec<Box<dyn Interpreter>>,
}

/// What a layer is read as: the interpreter and kind of each root, and
/// everything that reading says.
pub struct Reading {
    pub active: Vec<(NodeId, &'static str)>,
    pub rule_sets: Vec<(&'static str, &'static str)>,
    pub notes: Notes,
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
            #[cfg(feature = "jose")]
            Box::new(format::jose_compact::JoseCompact),
            #[cfg(feature = "json")]
            Box::new(format::json::Json),
            #[cfg(feature = "cbor")]
            Box::new(format::cbor::Cbor),
            #[cfg(feature = "ttlv")]
            Box::new(format::ttlv::Ttlv),
        ];
        let mut formats = formats;
        formats.extend(
            format::key::formats()
                .into_iter()
                .map(|key| Box::new(key) as Box<dyn Format>),
        );
        formats.push(Box::new(format::raw::Raw));
        Registry {
            formats,
            wrappers: vec![
                Box::new(wrap::hex::Hex),
                Box::new(wrap::base64::Base64),
                Box::new(wrap::base64::Base64Url),
            ],
            interpreters: interpret::builtin(),
        }
    }

    /// The formats and wrappers without any interpreter: every document
    /// is shown as its generic structure only.
    pub fn generic() -> Self {
        Registry {
            interpreters: Vec::new(),
            ..Registry::builtin()
        }
    }

    /// Adds interpreters to the built-in ones: those of the user's
    /// schemas. Where two are as sure of what a document is, the one
    /// added last is believed.
    pub fn add_interpreters(&mut self, interpreters: Vec<Box<dyn Interpreter>>) {
        self.interpreters.extend(interpreters);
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
        candidates.sort_by_key(|c| std::cmp::Reverse((c.confidence, self.exacting(c.format))));
        candidates
    }

    /// Every reading for the "decode as" dialogs: the detected ones in rank
    /// order, then all remaining combinations with no confidence.
    pub fn readings(&self, bytes: &[u8]) -> Vec<Candidate> {
        let mut all = self.detect(bytes);
        let wrappers = std::iter::once(None).chain(self.wrappers().map(|w| Some(w.id())));
        for wrapper in wrappers {
            // What the format would be given to read.
            let decoded = match wrapper.and_then(|id| self.wrapper(id)) {
                Some(wrapper) => wrapper.decode(bytes).unwrap_or_default(),
                None => bytes.to_vec(),
            };
            let offered = self
                .formats()
                .filter(|f| f.selectable() && f.offered_for(&decoded));
            for format in offered {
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
            None => self.decode_layer(format, &source.bytes, opts, 0, None),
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
        Some(self.decode_layer(self.format(format)?, bytes, opts, depth, None))
    }

    /// Decodes bytes that are to become children of `parent` in `layer`,
    /// which is `depth` documents down.
    pub fn decode_under(
        &self,
        layer: &Document,
        parent: Option<NodeId>,
        bytes: &[u8],
        opts: &DecodeOpts,
        depth: usize,
    ) -> Option<Document> {
        let format = self.format(layer.format)?;
        let mut doc = format.decode_under(layer, parent, bytes, opts);
        self.refresh(&mut doc);
        if depth + 1 < opts.max_layers {
            self.expand(&mut doc, format, opts, depth, false, None);
        }
        Some(doc)
    }

    /// Decodes one layer and the documents nested in it. `kind` is what
    /// the host says the document is.
    fn decode_layer(
        &self,
        format: &dyn Format,
        bytes: &[u8],
        opts: &DecodeOpts,
        depth: usize,
        kind: Option<&'static str>,
    ) -> Document {
        let mut doc = format.decode(bytes, opts);
        if let Some(kind) = kind {
            doc.interp.choice = InterpChoice::Host(kind);
        }
        self.refresh(&mut doc);
        if depth + 1 < opts.max_layers {
            self.expand(&mut doc, format, opts, depth, false, None);
        }
        doc
    }

    pub fn interpreters(&self) -> impl Iterator<Item = &dyn Interpreter> {
        self.interpreters.iter().map(|i| i.as_ref())
    }

    /// The kinds a layer of this format can be read as.
    pub fn kinds(&self, format: FormatId) -> Vec<Kind> {
        self.interpreters()
            .filter(|i| i.applies_to() == format)
            .flat_map(|i| i.kinds())
            .collect()
    }

    /// The interpreter that reads `kind` in documents of a format.
    fn interpreter(&self, format: FormatId, kind: &str) -> Option<(&dyn Interpreter, Kind)> {
        self.interpreters()
            .filter(|i| i.applies_to() == format)
            .find_map(|i| Some((i, i.kind(kind)?)))
    }

    /// The name a kind is shown under: `X.509 certificate`.
    pub fn kind_name(&self, format: FormatId, kind: &str) -> Option<&'static str> {
        self.interpreter(format, kind).map(|(_, kind)| kind.name)
    }

    /// What detection proposes for a root, however unsure.
    pub fn detect_kind(&self, doc: &Document, root: NodeId) -> Option<(Kind, Confidence)> {
        self.interpreters()
            .filter(|i| i.applies_to() == doc.format)
            .filter_map(|i| {
                let (kind, confidence) = i.detect(doc, root)?;
                Some((i.kind(kind)?, confidence))
            })
            .max_by_key(|(_, confidence)| *confidence)
    }

    /// Reads a layer: each root as the kind chosen for it, or as what it
    /// looks like. Cheap enough to call when an editor needs to know what
    /// a node is.
    pub fn read(&self, doc: &Document) -> Reading {
        let mut reading = Reading {
            active: Vec::new(),
            rule_sets: Vec::new(),
            notes: Notes::default(),
        };
        for &root in &doc.roots {
            let chosen = match doc.interp.choice {
                InterpChoice::Off => None,
                InterpChoice::Host(kind) | InterpChoice::User(kind) => {
                    self.interpreter(doc.format, kind)
                }
                InterpChoice::Auto => None,
            };
            // A host can be wrong, or name what no interpreter knows:
            // then the content speaks for itself.
            let detected = || {
                self.interpreters()
                    .filter(|i| i.applies_to() == doc.format)
                    .filter_map(|i| {
                        let (kind, confidence) = i.detect(doc, root)?;
                        (confidence >= Confidence::Medium).then_some((i, i.kind(kind)?, confidence))
                    })
                    .max_by_key(|(.., confidence)| *confidence)
                    .map(|(i, kind, _)| (i, kind))
            };
            let auto = !matches!(doc.interp.choice, InterpChoice::Off | InterpChoice::User(_));
            let Some((interpreter, kind)) = chosen.or_else(|| auto.then(detected).flatten()) else {
                continue;
            };
            interpreter.annotate(doc, root, kind.id, &mut reading.notes);
            reading.active.push((root, kind.id));
            let set = interpreter.rule_set(kind.id);
            if !reading.rule_sets.contains(&(set.id, set.name)) {
                reading.rule_sets.push((set.id, set.name));
            }
        }
        reading
    }

    /// Whether a diagnostic was made by an interpreter.
    fn interpreted_rule(&self, rule_id: &str) -> bool {
        let set = rule_id.split('.').next();
        rule_id == SIGNATURE_RULE
            || self
                .interpreters()
                .any(|i| i.rule_sets().iter().any(|s| Some(s.id) == set))
    }

    /// Brings up to date what depends on how the nodes of a layer relate:
    /// the names the format and the interpretation give them, the
    /// diagnostics of their rules, and whether what a signature covers is
    /// still what was read. Called after decoding and after every edit.
    pub fn refresh(&self, doc: &mut Document) {
        let Some(format) = self.format(doc.format) else {
            return;
        };
        let labels = format.annotate(doc);
        let mut found = format.validate(doc);
        let Reading {
            active,
            rule_sets,
            mut notes,
        } = self.read(doc);
        // The rules of the format may apply to parts only: CMS is BER
        // around parts that must be DER.
        if let Some(scope) = &notes.scope {
            let scope: HashSet<NodeId> = scope.iter().copied().collect();
            found.retain(|d| {
                d.node.is_some_and(|id| {
                    scope.contains(&id) || doc.ancestors(id).any(|a| scope.contains(&a))
                })
            });
        }
        for node in doc.nodes.items_mut() {
            node.label = None;
            node.diagnostics
                .retain(|d| !format.owns_rule(d.rule_id) && !self.interpreted_rule(d.rule_id));
        }
        doc.diagnostics
            .retain(|d| !format.owns_rule(d.rule_id) && !self.interpreted_rule(d.rule_id));
        for (id, label) in labels.into_iter().chain(std::mem::take(&mut notes.labels)) {
            doc.nodes[id].label = Some(label);
        }
        // A signed region is as it was read, or it is stale: once an edit
        // has changed it, it stays so through a save, until the bytes
        // are back or a verification succeeds.
        for signed in &notes.signed {
            let digest = interpret::signed_digest(doc, signed);
            if doc.interp.signed_ok.contains(&digest) {
                continue;
            }
            let touched = signed
                .covered
                .iter()
                .chain([&signed.signature])
                .any(|&id| doc.subtree_modified(id));
            if touched || doc.interp.signed_stale.contains(&digest) {
                doc.interp.signed_stale.insert(digest);
                found.push(Diagnostic {
                    severity: Severity::Warning,
                    rule_id: SIGNATURE_RULE,
                    message: "content changed, signature no longer matches".to_string(),
                    node: Some(signed.signature),
                    byte_range: doc.node(signed.signature).span.range(),
                });
            } else {
                doc.interp.signed_ok.insert(digest);
            }
        }
        found.append(&mut notes.diagnostics);
        for diagnostic in found {
            match diagnostic.node {
                Some(id) => doc.nodes[id].diagnostics.push(diagnostic),
                None => doc.diagnostics.push(diagnostic),
            }
        }
        doc.rule_set = format.rule_set().map(|set| set.id);
        doc.interp.active = active;
        doc.interp.rule_sets = rule_sets;
        doc.interp.hints = notes.hints;
        // What was verified was verified of other bytes.
        doc.verified.clear();
        self.rekind(doc, format);
        doc.finish();
    }

    /// Tells the documents nested in a layer what their hosts now say
    /// they are: the OID of an extension may have been edited.
    fn rekind(&self, doc: &mut Document, format: &dyn Format) {
        if doc.live().all(|(_, n)| n.embedded.is_none()) {
            return;
        }
        let mut kinds: HashMap<NodeId, &'static str> = format
            .embed_sites(doc)
            .into_iter()
            .filter_map(|site| Some((site.node, site.kind?)))
            .collect();
        kinds.extend(
            doc.interp
                .hints
                .iter()
                .filter_map(|hint| Some((hint.node, hint.kind?))),
        );
        let hosts: Vec<NodeId> = doc
            .live()
            .filter(|(_, n)| n.embedded.is_some())
            .map(|(id, _)| id)
            .collect();
        for host in hosts {
            let wanted = match kinds.get(&host) {
                Some(kind) => InterpChoice::Host(kind),
                None => InterpChoice::Auto,
            };
            let Some(embedded) = &mut doc.nodes[host].embedded else {
                continue;
            };
            let current = embedded.doc.interp.choice;
            let by_host = matches!(current, InterpChoice::Auto | InterpChoice::Host(_));
            if by_host && current != wanted {
                embedded.doc.interp.choice = wanted;
                self.refresh(&mut embedded.doc);
            }
        }
    }

    /// Chooses what a layer is read as.
    pub fn set_interpretation(&self, doc: &mut Document, choice: InterpChoice) {
        doc.interp.choice = choice;
        self.refresh(doc);
    }

    /// What can be created under `parent`: the elements of the format,
    /// then the ready-made structures of its interpreters.
    pub fn templates(&self, doc: &Document, parent: Option<NodeId>) -> Vec<Template> {
        let Some(format) = self.format(doc.format) else {
            return Vec::new();
        };
        let mut templates = format.templates(doc, parent);
        if !templates.is_empty() {
            for interpreter in self.interpreters().filter(|i| i.applies_to() == doc.format) {
                templates.extend(interpreter.templates(doc, parent));
            }
        }
        templates
    }

    /// The nodes of a layer that carry nested documents: where the format
    /// points, and where the interpretation does. An interpretation is
    /// firmer than a guess, and says what kind of document it is.
    fn sites(&self, doc: &Document, format: &dyn Format) -> Vec<EmbedSite> {
        let mut sites = format.embed_sites(doc);
        let mut at: HashMap<NodeId, usize> =
            sites.iter().enumerate().map(|(i, s)| (s.node, i)).collect();
        for &Hint { node, format, kind } in &doc.interp.hints {
            let firm = EmbedSite {
                node,
                wrapper: None,
                format: Some(format),
                origin: Origin::Interpreter,
                kind,
            };
            match at.get(&node) {
                Some(&i) if sites[i].origin == Origin::Suggested => sites[i] = firm,
                Some(&i) => sites[i].kind = sites[i].kind.or(kind),
                None => {
                    at.insert(node, sites.len());
                    sites.push(firm);
                }
            }
        }
        sites
    }

    /// Attaches the nested documents a format points at with certainty
    /// where there is none yet: after an edit, a node may have become one
    /// that carries a document (a string put under `x5c`).
    pub fn expand_missing(&self, doc: &mut Document, opts: &DecodeOpts, depth: usize) {
        if depth + 1 < opts.max_layers
            && let Some(format) = self.format(doc.format)
        {
            self.expand(doc, format, opts, depth, true, None);
        }
    }

    /// Brings the nested documents in line with what the interpretation
    /// points at now, after a change. One it pointed at whose host it no
    /// longer says carries it goes, and the content is read as it would
    /// be when the file is opened. A guess gives way where it now says
    /// something else, as it would then. One that is missing is
    /// attached. Without this a document would be read differently
    /// after an edit than after saving and opening it again, and an
    /// undo would find another tree than the one its positions are for.
    pub fn resync(&self, doc: &mut Document, opts: &DecodeOpts, depth: usize) {
        let Some(format) = self.format(doc.format) else {
            return;
        };
        let hinted: HashMap<NodeId, FormatId> = doc
            .interp
            .hints
            .iter()
            .map(|h| (h.node, h.format))
            .collect();
        // What the format itself says carries a document, as the layer
        // is now. A changed element is decoded on its own before it is
        // put in place, where the format may have taken it for another
        // (the signature of a compact JWS, alone, looks like a header).
        let own: Option<Vec<NodeId>> = format
            .sites_by_position()
            .then(|| format.embed_sites(doc).iter().map(|s| s.node).collect());
        let stale: Vec<NodeId> = doc
            .live()
            .filter(|(id, node)| {
                node.embedded
                    .as_ref()
                    .is_some_and(|e| match hinted.get(id) {
                        Some(format) => {
                            *format != e.doc.format
                                && matches!(e.origin, Origin::Interpreter | Origin::Suggested)
                        }
                        None => {
                            e.origin == Origin::Interpreter
                                // An emptied document stays: an undo
                                // fills it again.
                                || (e.origin == Origin::Wrapper
                                    && !e.doc.roots.is_empty()
                                    && own.as_ref().is_some_and(|own| !own.contains(id)))
                        }
                    })
            })
            .map(|(id, _)| id)
            .collect();
        for &id in &stale {
            doc.nodes[id].embedded = None;
        }
        if !stale.is_empty() {
            doc.finish();
        }
        if depth + 1 < opts.max_layers {
            self.expand(doc, format, opts, depth, false, Some(&stale));
            let hinted: Vec<NodeId> = hinted.into_keys().collect();
            self.expand(doc, format, opts, depth, true, Some(&hinted));
        }
    }

    /// The name of the rule set a layer is checked against.
    pub fn rule_set_name(&self, doc: &Document) -> Option<&'static str> {
        self.format(doc.format)?.rule_set().map(|set| set.name)
    }

    /// Attaches nested documents where the format points at them. With
    /// `only_missing`, guesses are left out and nodes that carry a
    /// document keep it. With `among`, only these nodes are looked at.
    fn expand(
        &self,
        doc: &mut Document,
        format: &dyn Format,
        opts: &DecodeOpts,
        depth: usize,
        only_missing: bool,
        among: Option<&[NodeId]>,
    ) {
        if among.is_some_and(|nodes| nodes.is_empty()) {
            return;
        }
        let mut sites = self.sites(doc, format);
        if let Some(nodes) = among {
            sites.retain(|site| nodes.contains(&site.node));
        }
        if only_missing {
            sites.retain(|site| {
                site.origin != Origin::Suggested && doc.node(site.node).embedded.is_none()
            });
        }
        if sites.is_empty() {
            return;
        }
        for site in sites {
            let node = doc.node(site.node);
            let skip = node.payload_skip();
            let payload = &doc.buffer[node.span.content()][skip..];
            let guess = site.origin == Origin::Suggested;
            // Through the text encoding, where the host says there is one.
            let (steps, bytes) = match site.wrapper {
                Some(id) => {
                    let decoded = match self.wrapper(id) {
                        Some(wrapper) => wrapper
                            .decode(payload)
                            .map(|bytes| (wrapper.style(payload), bytes))
                            .map_err(|e| e.message)
                            .and_then(|(style, bytes)| {
                                // What a format merely recognises must come
                                // back as written, spare bits and all.
                                if site.origin != Origin::Wrapper
                                    && wrapper.encode(&bytes, &style) != payload
                                {
                                    return Err(format!("not plain {}", wrapper.name()));
                                }
                                Ok((style, bytes))
                            }),
                        None => Err(format!("no `{}` wrapper in this build", id.0)),
                    };
                    match decoded {
                        Ok((style, bytes)) => (vec![Step { wrapper: id, style }], bytes),
                        Err(_) if site.origin != Origin::Wrapper => continue,
                        Err(message) => {
                            let byte_range = doc.nodes[site.node].span.content();
                            doc.nodes[site.node].diagnostics.push(Diagnostic {
                                severity: Severity::Error,
                                rule_id: "wrap.decode",
                                message,
                                node: Some(site.node),
                                byte_range,
                            });
                            continue;
                        }
                    }
                }
                None => (Vec::new(), payload.to_vec()),
            };
            let inner_format = match site.format.and_then(|id| self.format(id)) {
                Some(format) => format,
                // A guess: attach only what parses without a single error.
                None if guess => {
                    let clean = self
                        .formats()
                        .filter(|f| f.selectable())
                        .find(|f| f.detect(&bytes) == Confidence::High);
                    match clean {
                        Some(format) => format,
                        None => continue,
                    }
                }
                // The host says there is a document: read it as whatever
                // the bytes look most like.
                None => self
                    .detect_direct(&bytes)
                    .unwrap_or_else(|| self.fallback()),
            };
            let inner = self.decode_layer(inner_format, &bytes, opts, depth + 1, site.kind);
            doc.nodes[site.node].embedded = Some(Embedded {
                skip,
                steps,
                doc: Box::new(inner),
                origin: site.origin,
            });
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
        let mut best: Option<(&dyn Format, (Confidence, bool))> = None;
        for format in self.formats() {
            let rank = (format.detect(bytes), format.exacting());
            if rank > best.map_or((Confidence::None, true), |(_, r)| r) {
                best = Some((format, rank));
            }
        }
        best.map(|(f, _)| f)
    }

    fn exacting(&self, format: FormatId) -> bool {
        self.format(format).is_some_and(|f| f.exacting())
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
                    self.decode_layer(format, &bytes, opts, depth + 1, None),
                )
            }
            None => (
                Vec::new(),
                self.decode_layer(format, payload, opts, depth + 1, None),
            ),
        };
        let mut inner = inner;
        inner.canonical = doc.canonical;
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
