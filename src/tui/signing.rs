//! `s`: signs a changed certificate, request, CRL, JWS or COSE message
//! again, with a key from another tab or from a file.

use super::app::{App, Mode};
#[cfg(feature = "sign")]
use super::app::{PickItem, Picker};
#[cfg(feature = "sign")]
use super::editing::PickAction;
use super::editing::{Input, Purpose};

#[cfg(feature = "sign")]
use std::rc::Rc;

#[cfg(feature = "sign")]
use crate::{
    core::{Document, NodePath},
    edit::{self, EditOp},
    sign::{self, Fit, Signer},
    verify::{self, Candidate},
};

impl App {
    /// The private keys at hand: the signers the program was given
    /// (services such as a token), those in the other tabs, then those
    /// in files given earlier. With why some keys found cannot sign.
    #[cfg(feature = "sign")]
    fn sign_keys(&self) -> (Vec<Rc<dyn Signer>>, Vec<String>) {
        let mut found: Vec<Rc<dyn Signer>> = self.signers.clone();
        let mut problems = Vec::new();
        let others = self
            .views
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != self.active)
            .map(|(_, other)| (other.doc.source.name(), &other.doc))
            .chain(self.key_files.iter().map(|(name, doc)| (name.clone(), doc)));
        for (name, doc) in others {
            let (keys, why) = sign::signers(doc, &name);
            found.extend(keys.into_iter().map(Rc::from));
            problems.extend(why);
        }
        (found, problems)
    }

    /// The public keys at hand, to tell which private key a signature
    /// expects.
    #[cfg(feature = "sign")]
    pub(super) fn public_keys(&self) -> Vec<Candidate> {
        let mut keys = Vec::new();
        for view in &self.views {
            keys.extend(verify::keys(&view.doc, &view.doc.source.name()));
        }
        for (name, doc) in &self.key_files {
            keys.extend(verify::keys(doc, name));
        }
        keys
    }

    /// `s`: lists the signatures in the file that can be made again,
    /// each with the private keys at hand that can make it. The key the
    /// structure expects (that of the issuer, or its own when it is
    /// self-signed) comes first.
    #[cfg(feature = "sign")]
    pub(super) fn sign(&mut self) {
        let Some(view) = self.view() else { return };
        let targets = sign::targets(&view.doc);
        if targets.is_empty() {
            self.message = Some(
                "nothing here carries a signature or MAC that can be made again (X.509, JWS, COSE)"
                    .to_string(),
            );
            return;
        }
        let (signers, problems) = self.sign_keys();
        let public = self.public_keys();
        let mut items = Vec::new();
        for (t, target) in targets.iter().enumerate() {
            let goto = PickAction::Goto(NodePath {
                hosts: target.hosts.as_slice().into(),
                id: target.node,
            });
            if let Err(reason) = &target.alg {
                items.push(PickItem::new(
                    format!("✗ {} cannot be made: {reason}", target.what),
                    goto,
                ));
                continue;
            }
            let mut usable: Vec<(usize, Fit)> = signers
                .iter()
                .enumerate()
                .filter(|(_, s)| sign::can_sign(target, s.as_ref()))
                .map(|(s, signer)| (s, sign::fit(target, signer.as_ref(), &public)))
                .collect();
            // The expected key first, a key known to be another last.
            usable.sort_by_key(|(_, fit)| match fit {
                Fit::Expected(_) => 0,
                Fit::Unknown => 1,
                Fit::Other(_) => 2,
            });
            if usable.is_empty() {
                items.push(PickItem::new(
                    format!("? {}: no key at hand fits it", target.what),
                    goto,
                ));
            }
            for (s, fit) in usable {
                let (mark, note) = match fit {
                    Fit::Expected(_) => ('✓', "the expected key"),
                    Fit::Unknown => (' ', ""),
                    Fit::Other(_) => ('!', "not the expected key"),
                };
                let mut item = PickItem::new(
                    format!("{mark} Sign {} with {}", target.what, signers[s].name()),
                    PickAction::Sign {
                        target: t,
                        signer: s,
                    },
                );
                item.note = note;
                items.push(item);
            }
        }
        items.push(PickItem::new(
            "Sign with the key in a file…",
            PickAction::SignKeyFile,
        ));
        // Keys that r2 holds, for each signature that can be made.
        #[cfg(feature = "r2")]
        {
            let signable: Vec<usize> = (0..targets.len())
                .filter(|&t| targets[t].alg.is_ok())
                .collect();
            for &t in &signable {
                let label = if signable.len() == 1 {
                    "Sign with a key in r2…".to_string()
                } else {
                    format!("Sign {} with a key in r2…", targets[t].what)
                };
                items.push(PickItem::new(label, PickAction::R2SignKeys { target: t }));
            }
        }
        if let Some(problem) = problems.first() {
            self.message = Some(problem.clone());
        }
        self.mode = Mode::Picker(Picker {
            title: "Sign again: choose a key".to_string(),
            items,
            selected: 0,
            filter: None,
        });
    }

    #[cfg(not(feature = "sign"))]
    pub(super) fn sign(&mut self) {
        self.message =
            Some("this build cannot sign: it was compiled without the sign feature".to_string());
    }

    /// Makes the signature of a target with a signer, both as `sign`
    /// listed them, puts it in place of the old one and verifies it.
    #[cfg(feature = "sign")]
    pub(super) fn sign_with(&mut self, target: usize, signer: usize) {
        let Some(view) = self.view() else { return };
        let (signers, _) = self.sign_keys();
        let (Some(target), Some(signer)) = (
            sign::targets(&view.doc).into_iter().nth(target),
            signers.get(signer),
        ) else {
            self.message = Some("the file or the keys changed; press s again".to_string());
            return;
        };
        let signer = signer.as_ref();
        let fit = sign::fit(&target, signer, &self.public_keys());
        let node = NodePath {
            hosts: target.hosts.as_slice().into(),
            id: target.node,
        };
        let Some(at) = edit::path_of(&view.doc, &node) else {
            return;
        };
        let content = match sign::sign(&target, signer) {
            Ok(content) => content,
            Err(reason) => {
                self.message = Some(reason);
                return;
            }
        };
        let key = sign::candidate(signer);
        self.place_signature(&target, &at, content, signer.name(), &fit, key, None);
    }

    /// Puts a new signature in place of the old one and checks it with
    /// the signer's key, if there is one: a signature that verifies is no
    /// longer reported as stale. `service` checks in place of the
    /// program's own verifier.
    #[cfg(feature = "sign")]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn place_signature(
        &mut self,
        target: &verify::Target,
        at: &edit::TreePath,
        content: Vec<u8>,
        name: &str,
        fit: &Fit,
        key: Option<Candidate>,
        service: Option<&dyn crate::crypto::Verifier>,
    ) -> bool {
        if !self.run_edit(EditOp::SetValue {
            at: at.clone(),
            content,
        }) {
            return false;
        }
        let mut message = match fit {
            // The warning first: the status line may cut the rest.
            Fit::Other(expected) => {
                format!("signed with {name}, NOT the expected key ({expected})")
            }
            Fit::Expected(_) | Fit::Unknown => format!("signed {} with {name}", target.what),
        };
        if let Some(key) = key {
            let App {
                registry,
                views,
                active,
                verifier,
                ..
            } = self;
            let verifier = service.unwrap_or(verifier.as_ref());
            let doc: &mut Document = &mut views[*active].doc;
            let signed =
                edit::node_at(doc, at).and_then(|node| sign::target_at(doc, &node.hosts, node.id));
            if let Some(signed) = signed {
                let outcome = verify::check_target(verifier, &signed, &[key]);
                if outcome.ok != Some(true) {
                    message = format!("{}: {}", message, outcome.message);
                }
                verify::record(registry, doc, &[outcome]);
            }
        }
        self.message = Some(message);
        true
    }

    #[cfg(not(feature = "sign"))]
    pub(super) fn sign_with(&mut self, _target: usize, _signer: usize) {}

    pub(super) fn ask_sign_key_file(&mut self) {
        self.mode = Mode::Input(Input::new(
            "Key file",
            "a PKCS#8 private key (RSA, EC, Ed25519), or for a MAC a JWK or COSE_Key",
            String::new(),
            Purpose::SignKeyFile,
        ));
    }

    /// Takes the private keys of a file on disk into account and lists
    /// what can be signed again. The reason when the file holds no key
    /// that can sign.
    #[cfg(feature = "sign")]
    pub(super) fn add_sign_key_file(&mut self, path: &std::path::Path) -> Result<(), String> {
        let bytes = std::fs::read(path)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        let source = crate::core::Source {
            path: Some(path.to_path_buf()),
            bytes,
        };
        let name = source.name();
        let doc = self.registry.open(source, &self.opts);
        let (found, problems) = sign::signers(&doc, &name);
        if found.is_empty() {
            return Err(problems.into_iter().next().unwrap_or_else(|| {
                format!(
                    "no PKCS#8 private key or secret key found in {}",
                    path.display()
                )
            }));
        }
        self.key_files.retain(|(known, _)| *known != name);
        self.key_files.push((name, doc));
        self.sign();
        Ok(())
    }

    #[cfg(not(feature = "sign"))]
    pub(super) fn add_sign_key_file(&mut self, _path: &std::path::Path) -> Result<(), String> {
        Err("this build cannot sign".to_string())
    }
}
