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
            // What cannot be made as it stands may still be made under
            // another algorithm, if the structure can name one.
            if let Err(reason) = &target.alg {
                items.push(PickItem::new(
                    format!("✗ {} cannot be made: {reason}", target.what),
                    goto.clone(),
                ));
                if target.naming.is_none() {
                    continue;
                }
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
            // Keys of another type: the structure names their algorithm
            // first.
            let others: Vec<usize> = (0..signers.len())
                .filter(|&s| !sign::can_sign(target, signers[s].as_ref()))
                .filter(|&s| !sign::choices(&view.doc, target, signers[s].as_ref()).is_empty())
                .collect();
            if usable.is_empty() && others.is_empty() && target.alg.is_ok() {
                items.push(PickItem::new(
                    format!("? {}: no key at hand fits it", target.what),
                    goto,
                ));
            }
            let switchable = !usable.is_empty() && target.naming.is_some();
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
                        switch: None,
                    },
                );
                item.note = note;
                items.push(item);
            }
            for s in others {
                let mut item = PickItem::new(
                    format!("  Sign {} with {}…", target.what, signers[s].name()),
                    PickAction::SignAlgs {
                        target: t,
                        signer: s,
                    },
                );
                item.note = "a key of another type: changes the algorithm";
                items.push(item);
            }
            if switchable {
                items.push(PickItem::new(
                    format!("  Sign {} under another algorithm…", target.what),
                    PickAction::SignOther { target: t },
                ));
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
                .filter(|&t| targets[t].alg.is_ok() || targets[t].naming.is_some())
                .collect();
            for &t in &signable {
                let of = if signable.len() == 1 {
                    String::new()
                } else {
                    format!(" {}", targets[t].what)
                };
                items.push(PickItem::new(
                    format!("Sign{of} with a key in r2…"),
                    PickAction::R2SignKeys {
                        target: t,
                        other: false,
                    },
                ));
                if targets[t].alg.is_ok() && targets[t].naming.is_some() {
                    items.push(PickItem::new(
                        format!("Sign{of} with a key in r2, under another algorithm…"),
                        PickAction::R2SignKeys {
                            target: t,
                            other: true,
                        },
                    ));
                }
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

    /// The algorithms a key can make for a target, as a dialog; `action`
    /// is what choosing one does.
    #[cfg(feature = "sign")]
    pub(super) fn alg_picker(
        &mut self,
        name: &str,
        choices: Vec<sign::Choice>,
        action: impl Fn(String) -> PickAction,
    ) {
        if choices.is_empty() {
            self.message = Some(format!(
                "{name} can make none of the algorithms this structure can name"
            ));
            return;
        }
        let items = choices
            .into_iter()
            .map(|choice| {
                let mut item = PickItem::new(choice.name.clone(), action(choice.name));
                if choice.current {
                    item.note = "the algorithm now";
                }
                item
            })
            .collect();
        self.mode = Mode::Picker(Picker {
            title: format!("Sign with {name}: choose the algorithm"),
            items,
            selected: 0,
            filter: None,
        });
    }

    /// The target and the signer at the places `sign` listed them.
    #[cfg(feature = "sign")]
    fn sign_pair(
        &mut self,
        target: usize,
        signer: usize,
    ) -> Option<(verify::Target, Rc<dyn Signer>)> {
        let view = self.view()?;
        let (signers, _) = self.sign_keys();
        let pair = sign::targets(&view.doc)
            .into_iter()
            .nth(target)
            .zip(signers.get(signer).cloned());
        if pair.is_none() {
            self.message = Some("the file or the keys changed; press s again".to_string());
        }
        pair
    }

    /// Lists the algorithms a signer can make for a target.
    #[cfg(feature = "sign")]
    pub(super) fn sign_algs(&mut self, target: usize, signer: usize) {
        let Some((signed, key)) = self.sign_pair(target, signer) else {
            return;
        };
        let Some(view) = self.view() else { return };
        let choices = sign::choices(&view.doc, &signed, key.as_ref());
        self.alg_picker(key.name(), choices, |name| PickAction::Sign {
            target,
            signer,
            switch: Some(name),
        });
    }

    /// Lists the keys at hand that can sign a target under some
    /// algorithm it can name.
    #[cfg(feature = "sign")]
    pub(super) fn sign_other(&mut self, target: usize) {
        let Some(view) = self.view() else { return };
        let Some(signed) = sign::targets(&view.doc).into_iter().nth(target) else {
            return;
        };
        let (signers, _) = self.sign_keys();
        let items: Vec<PickItem> = signers
            .iter()
            .enumerate()
            .filter(|(_, s)| !sign::choices(&view.doc, &signed, s.as_ref()).is_empty())
            .map(|(signer, s)| {
                PickItem::new(
                    format!("{}…", s.name()),
                    PickAction::SignAlgs { target, signer },
                )
            })
            .collect();
        self.mode = Mode::Picker(Picker {
            title: "Sign under another algorithm: choose a key".to_string(),
            items,
            selected: 0,
            filter: None,
        });
    }

    /// What signing a target under another algorithm takes: the edits
    /// that make the structure name it, and the target as it is after
    /// them, with the message to sign. The name is part of what is
    /// signed, so the edits are tried on a copy first; the file itself
    /// changes only once there is a signature. `at` is where the
    /// signature is. Without `switch` the target is signed as it is.
    #[cfg(feature = "sign")]
    pub(super) fn sign_plan(
        &self,
        target: &verify::Target,
        at: &edit::TreePath,
        signer: &dyn Signer,
        switch: Option<&str>,
    ) -> Result<(Vec<EditOp>, verify::Target), String> {
        let Some(name) = switch else {
            return Ok((Vec::new(), target.clone()));
        };
        let stale = || "the file or the keys changed; press s again".to_string();
        let view = self.view().ok_or_else(stale)?;
        let choice = sign::choices(&view.doc, target, signer)
            .into_iter()
            .find(|choice| choice.name == name)
            .ok_or_else(stale)?;
        let edits = sign::switch(&view.doc, target, &choice)?;
        let mut trial = view.doc.clone();
        let editor = edit::Editor {
            registry: &self.registry,
            opts: &self.opts,
        };
        for op in &edits {
            editor.apply(&mut trial, op)?;
        }
        let signed = edit::node_at(&trial, at)
            .and_then(|node| sign::target_at(&trial, &node.hosts, node.id))
            .filter(|signed| signed.alg.as_ref() == Ok(&choice.alg))
            .ok_or_else(|| {
                format!(
                    "{} cannot be written into this structure as its algorithm",
                    choice.name
                )
            })?;
        Ok((edits, signed))
    }

    /// Makes the signature of a target with a signer, both as `sign`
    /// listed them, puts it in place of the old one and verifies it.
    /// With `switch`, the structure names that algorithm first.
    #[cfg(feature = "sign")]
    pub(super) fn sign_with(&mut self, target: usize, signer: usize, switch: Option<&str>) {
        let Some((target, signer)) = self.sign_pair(target, signer) else {
            return;
        };
        let Some(view) = self.view() else { return };
        let signer = signer.as_ref();
        let node = NodePath {
            hosts: target.hosts.as_slice().into(),
            id: target.node,
        };
        let Some(at) = edit::path_of(&view.doc, &node) else {
            return;
        };
        let made = self
            .sign_plan(&target, &at, signer, switch)
            .and_then(|(edits, signed)| Ok((sign::sign(&signed, signer)?, edits, signed)));
        let (content, edits, signed) = match made {
            Ok(made) => made,
            Err(reason) => {
                self.message = Some(reason);
                return;
            }
        };
        let fit = sign::fit(&signed, signer, &self.public_keys());
        let key = sign::candidate(signer);
        self.place_signature(
            &signed,
            &at,
            edits,
            content,
            switch,
            signer.name(),
            &fit,
            key,
            None,
        );
    }

    /// Puts a new signature in place of the old one and checks it with
    /// the signer's key, if there is one: a signature that verifies is no
    /// longer reported as stale. `edits` come first: they make the
    /// structure name another algorithm, `switch`, and `target` is the
    /// target as it is after them. `service` checks in place of the program's own
    /// verifier.
    #[cfg(feature = "sign")]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn place_signature(
        &mut self,
        target: &verify::Target,
        at: &edit::TreePath,
        mut edits: Vec<EditOp>,
        content: Vec<u8>,
        switch: Option<&str>,
        name: &str,
        fit: &Fit,
        key: Option<Candidate>,
        service: Option<&dyn crate::crypto::Verifier>,
    ) -> bool {
        let switch = switch.filter(|_| !edits.is_empty());
        edits.push(EditOp::SetValue {
            at: at.clone(),
            content,
        });
        if !self.run_edits(&edits) {
            return false;
        }
        let mut message = match fit {
            // The warning first: the status line may cut the rest.
            Fit::Other(expected) => {
                format!("signed with {name}, NOT the expected key ({expected})")
            }
            Fit::Expected(_) | Fit::Unknown => format!("signed {} with {name}", target.what),
        };
        if let Some(algorithm) = switch {
            message = format!("now {algorithm}: {message}");
        }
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
    pub(super) fn sign_with(&mut self, _target: usize, _signer: usize, _switch: Option<&str>) {}

    #[cfg(not(feature = "sign"))]
    pub(super) fn sign_algs(&mut self, _target: usize, _signer: usize) {}

    #[cfg(not(feature = "sign"))]
    pub(super) fn sign_other(&mut self, _target: usize) {}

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
