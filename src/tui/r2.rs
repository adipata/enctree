//! Keys held by r2: `s` signs with one and `V` checks with one, through
//! r2's local HTTP API.
//!
//! The address is asked for the first time r2 is chosen and kept until
//! the program ends; the API key only when r2 answers that it wants one.
//! A request can take as long as the r2 operator takes to be back at
//! the prompt, so it is announced in the status line first and made
//! once that is on screen.

#[cfg(not(feature = "r2"))]
use super::app::App;

/// Something to ask of r2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum R2Job {
    /// List the keys that can make the signature of this target. With
    /// `other`, under any algorithm the structure can name.
    SignKeys { target: usize, other: bool },
    /// Make the signature of this target with this key; `switch` names
    /// another algorithm for the structure to carry.
    Sign {
        target: usize,
        reference: String,
        switch: Option<String>,
    },
    /// List the keys that can check the signatures of the file.
    VerifyKeys,
    /// Check the signatures of the file with this key.
    Verify { reference: String },
}

#[cfg(not(feature = "r2"))]
impl App {
    pub(super) fn r2_start(&mut self, _job: R2Job) {}

    pub(super) fn r2_set_url(&mut self, _text: &str) -> Result<(), String> {
        Err("this build cannot reach r2".to_string())
    }

    pub(super) fn r2_set_api_key(&mut self, _text: &str) {}

    pub(super) fn r2_sign_algs(&mut self, _target: usize, _reference: &str) {}

    /// Does what was announced in the frame just drawn. Whether there
    /// was something to do.
    pub fn run_pending(&mut self) -> bool {
        false
    }
}

#[cfg(feature = "r2")]
pub use with_r2::Session;

#[cfg(feature = "r2")]
mod with_r2 {
    use super::R2Job;
    use crate::core::NodePath;
    use crate::crypto::r2::{
        Client, DEFAULT_URL, Error, KeyEntry, KeyList, R2Key, R2Verifier, Url,
    };
    use crate::crypto::{Key, Signer};
    use crate::edit;
    use crate::sign::{self, Fit};
    use crate::tui::app::{App, Mode, PickItem, Picker};
    use crate::tui::editing::{Input, PickAction, Purpose};
    use crate::verify::{self, Candidate};

    /// The connection to r2 and what it last listed.
    #[derive(Debug, Default)]
    pub struct Session {
        /// Set once the address was given. Tests set it themselves, with
        /// timeouts of their own.
        pub client: Option<Client>,
        /// r2 answered at this address: it is kept even if a later
        /// request finds nobody there.
        reached: bool,
        /// The keys of the last list.
        keys: Vec<KeyEntry>,
        /// What goes on once the address or the API key was typed.
        waiting: Option<R2Job>,
        /// What is done after the next frame.
        pending: Option<R2Job>,
    }

    /// The key r2 knows by a reference, as a key to verify with.
    fn held(reference: &str) -> Candidate {
        Candidate {
            key: Key::Held(reference.to_string()),
            from: format!("the key {reference} in r2"),
            id: None,
            subject: None,
        }
    }

    /// Lines about what the list leaves out.
    fn notes(list: &KeyList) -> Vec<String> {
        let mut notes = Vec::new();
        for provider in &list.not_logged_in {
            notes.push(format!(
                "{provider} is left out: not logged in. Run `login {provider}` in r2."
            ));
        }
        for provider in &list.incomplete {
            notes.push(format!(
                "r2 is still reading the keys of {provider}: the list may grow."
            ));
        }
        notes
    }

    impl App {
        /// Asks r2 for something, after asking for its address the
        /// first time.
        pub(in crate::tui) fn r2_start(&mut self, job: R2Job) {
            if self.r2.client.is_some() {
                self.r2_queue(job);
                return;
            }
            self.r2.waiting = Some(job);
            self.mode = Mode::Input(Input::new(
                "r2 API address",
                "where `api start` listens in r2; kept until enctree ends",
                DEFAULT_URL.to_string(),
                Purpose::R2Url,
            ));
        }

        pub(in crate::tui) fn r2_set_url(&mut self, text: &str) -> Result<(), String> {
            let url = Url::parse(text)?;
            self.r2.client = Some(Client::new(url));
            self.r2.reached = false;
            if let Some(job) = self.r2.waiting.take() {
                self.r2_queue(job);
            }
            Ok(())
        }

        pub(in crate::tui) fn r2_set_api_key(&mut self, text: &str) {
            // What cannot be in a header is not a key.
            let key: String = text.chars().filter(|c| c.is_ascii_graphic()).collect();
            let key = key.as_str();
            if key.is_empty() {
                self.r2.waiting = None;
                return;
            }
            if let Some(client) = &mut self.r2.client {
                client.api_key = Some(key.to_string());
            }
            if let Some(job) = self.r2.waiting.take() {
                self.r2_queue(job);
            }
        }

        /// Announces a request; `run_pending` makes it once the
        /// announcement is on screen.
        fn r2_queue(&mut self, job: R2Job) {
            let Some(client) = &self.r2.client else {
                return;
            };
            self.mode = Mode::Normal;
            self.message = Some(format!(
                "waiting for r2 at {}… (it answers when it is at its prompt)",
                client.url
            ));
            self.r2.pending = Some(job);
        }

        /// Does what was announced in the frame just drawn. Whether
        /// there was something to do.
        pub fn run_pending(&mut self) -> bool {
            let Some(job) = self.r2.pending.take() else {
                return false;
            };
            self.message = None;
            let Some(client) = self.r2.client.clone() else {
                return true;
            };
            let result = match &job {
                R2Job::SignKeys { target, other } => self.r2_sign_keys(&client, *target, *other),
                R2Job::Sign {
                    target,
                    reference,
                    switch,
                } => self.r2_sign(&client, *target, reference, switch.as_deref()),
                R2Job::VerifyKeys => self.r2_verify_keys(&client),
                R2Job::Verify { reference } => self.r2_verify(&client, reference),
            };
            match result {
                Ok(()) => self.r2.reached = true,
                Err(error) => self.r2_failed(job, error),
            }
            true
        }

        /// Shows an error of r2, or asks for what would fix it.
        fn r2_failed(&mut self, job: R2Job, error: Error) {
            if matches!(error, Error::Api { .. }) {
                self.r2.reached = true;
            }
            if error.unauthorized() {
                let had = self.r2.client.as_ref().is_some_and(|c| c.api_key.is_some());
                self.r2.waiting = Some(job);
                self.mode = Mode::Input(Input::new(
                    "r2 API key",
                    if had {
                        "r2 refused that key; it is new at every `api start`"
                    } else {
                        "the key r2 printed at `api start`; kept until enctree ends"
                    },
                    String::new(),
                    Purpose::R2ApiKey,
                ));
                return;
            }
            // Several objects go by the reference: the choice is offered.
            if let Error::Api {
                kind, candidates, ..
            } = &error
                && kind == "ambiguous_key"
                && !candidates.is_empty()
            {
                let action = |reference: &String| match &job {
                    R2Job::Sign { target, switch, .. } => Some(PickAction::R2Sign {
                        target: *target,
                        reference: reference.clone(),
                        switch: switch.clone(),
                    }),
                    R2Job::Verify { .. } => Some(PickAction::R2Verify {
                        reference: reference.clone(),
                    }),
                    _ => None,
                };
                let items: Vec<PickItem> = candidates
                    .iter()
                    .filter_map(|c| Some(PickItem::new(c.clone(), action(c)?)))
                    .collect();
                if !items.is_empty() {
                    self.mode = Mode::Picker(Picker {
                        title: "r2: several keys go by that reference".to_string(),
                        items,
                        selected: 0,
                        filter: None,
                    });
                    return;
                }
            }
            // An address nobody ever answered at is asked for again.
            if !self.r2.reached && matches!(error, Error::Transport { sent: false, .. }) {
                self.r2.client = None;
            }
            self.mode = Mode::Notice {
                title: "r2".to_string(),
                lines: error.lines(),
            };
        }

        /// The list of r2's keys as a dialog with a filter.
        fn r2_key_picker(
            &mut self,
            client: &Client,
            title: String,
            mut items: Vec<PickItem>,
            list: &KeyList,
            none: String,
        ) {
            let notes = notes(list);
            if items.is_empty() {
                let mut lines = vec![none];
                lines.extend(notes);
                self.mode = Mode::Notice {
                    title: format!("r2 at {}", client.url),
                    lines,
                };
                return;
            }
            items.extend(
                notes
                    .into_iter()
                    .map(|note| PickItem::new(note, PickAction::Note)),
            );
            self.mode = Mode::Picker(Picker {
                title,
                items,
                selected: 0,
                filter: Some(String::new()),
            });
        }

        fn r2_sign_keys(
            &mut self,
            client: &Client,
            target: usize,
            other: bool,
        ) -> Result<(), Error> {
            let Some(view) = self.view() else {
                return Ok(());
            };
            let Some(signed) = sign::targets(&view.doc).into_iter().nth(target) else {
                return Ok(());
            };
            let list = client.keys(None)?;
            let Some(view) = self.view() else {
                return Ok(());
            };
            let public = self.public_keys();
            // Rank 0 to 2: keys that make the signature as it is, the
            // expected key first. Rank 3: keys of another type, which
            // lead on to the algorithms they can make.
            let mut usable: Vec<(u8, &KeyEntry)> = list
                .keys
                .iter()
                .filter_map(|entry| {
                    let signer = R2Key::new(client.clone(), entry.clone());
                    let direct = !other
                        && signed.alg.as_ref().is_ok_and(|alg| entry.signs(alg))
                        && sign::can_sign(&signed, &signer);
                    if direct {
                        return Some((
                            match sign::fit(&signed, &signer, &public) {
                                Fit::Expected(_) => 0,
                                Fit::Unknown => 1,
                                Fit::Other(_) => 2,
                            },
                            entry,
                        ));
                    }
                    let choices = sign::choices(&view.doc, &signed, &signer);
                    choices
                        .iter()
                        .any(|choice| entry.signs(&choice.alg))
                        .then_some((3, entry))
                })
                .collect();
            usable.sort_by_key(|(rank, _)| *rank);
            let items = usable
                .into_iter()
                .map(|(rank, entry)| {
                    let (mark, note) = match rank {
                        0 => ('✓', "the expected key"),
                        2 => ('!', "not the expected key"),
                        3 if !other => (' ', "a key of another type: changes the algorithm"),
                        _ => (' ', ""),
                    };
                    let reference = entry.reference.clone();
                    let mut item = PickItem::new(
                        format!(
                            "{mark} {}  ({}){}",
                            entry.reference,
                            entry.kind(),
                            if rank == 3 { "…" } else { "" }
                        ),
                        if rank == 3 {
                            PickAction::R2SignAlgs { target, reference }
                        } else {
                            PickAction::R2Sign {
                                target,
                                reference,
                                switch: None,
                            }
                        },
                    );
                    item.note = note;
                    item
                })
                .collect();
            let none = format!("r2 lists no key that can make the {}.", signed.what);
            self.r2_key_picker(
                client,
                format!("Sign with a key in r2 ({})", client.url),
                items,
                &list,
                none,
            );
            self.r2.keys = list.keys;
            Ok(())
        }

        /// Lists the algorithms a key of the last list can make for a
        /// target. Nothing is asked of r2.
        pub(in crate::tui) fn r2_sign_algs(&mut self, target: usize, reference: &str) {
            let (Some(view), Some(client)) = (self.view(), self.r2.client.clone()) else {
                return;
            };
            let signed = sign::targets(&view.doc).into_iter().nth(target);
            let entry = self.r2.keys.iter().find(|k| k.reference == reference);
            let (Some(signed), Some(entry)) = (signed, entry.cloned()) else {
                self.message = Some("the file or the keys changed; press s again".to_string());
                return;
            };
            let signer = R2Key::new(client, entry.clone());
            let choices = sign::choices(&view.doc, &signed, &signer)
                .into_iter()
                .filter(|choice| entry.signs(&choice.alg))
                .collect();
            let reference = reference.to_string();
            self.alg_picker(signer.name(), choices, |name| PickAction::R2Sign {
                target,
                reference: reference.clone(),
                switch: Some(name),
            });
        }

        fn r2_sign(
            &mut self,
            client: &Client,
            target: usize,
            reference: &str,
            switch: Option<&str>,
        ) -> Result<(), Error> {
            let Some(view) = self.view() else {
                return Ok(());
            };
            let Some(signed) = sign::targets(&view.doc).into_iter().nth(target) else {
                self.message = Some("the file changed; press s again".to_string());
                return Ok(());
            };
            let node = NodePath {
                hosts: signed.hosts.as_slice().into(),
                id: signed.node,
            };
            let Some(at) = edit::path_of(&view.doc, &node) else {
                return Ok(());
            };
            // The entry of the list; a reference r2 itself proposed for
            // an ambiguous one may not be in it.
            let entry = self
                .r2
                .keys
                .iter()
                .find(|k| k.reference == reference)
                .cloned();
            let signer = entry.clone().map(|entry| R2Key::new(client.clone(), entry));
            // Under another algorithm, the structure names it first and
            // the signature is over the result.
            let (edits, signed) = match (&signer, switch) {
                (Some(signer), _) => self
                    .sign_plan(&signed, &at, signer, switch)
                    .map_err(Error::Request)?,
                (None, None) => (Vec::new(), signed),
                (None, Some(_)) => {
                    return Err(Error::Request(format!(
                        "{reference} is not in the list r2 gave; list the keys again"
                    )));
                }
            };
            let Ok(alg) = signed.alg.clone() else {
                return Ok(());
            };
            let fit = match &signer {
                Some(signer) => sign::fit(&signed, signer, &self.public_keys()),
                None => Fit::Unknown,
            };
            let name = match &signer {
                Some(signer) => signer.name().to_string(),
                None => format!("the key {reference} in r2"),
            };
            let signature = client.sign(reference, &alg, &signed.message)?;
            let content = sign::content(&signed, &signature).map_err(Error::Request)?;
            // The new signature is checked here when r2 gave the public
            // key and this program has the algorithm, by r2 otherwise.
            let public = signer
                .as_ref()
                .and_then(|signer| sign::candidate(signer))
                .filter(|c| self.verifier.supports(&alg, &c.key));
            match (public, entry) {
                (Some(key), _) => {
                    self.place_signature(
                        &signed,
                        &at,
                        edits,
                        content,
                        switch,
                        &name,
                        &fit,
                        Some(key),
                        None,
                    );
                }
                (None, Some(entry)) if entry.verifies(&alg) => {
                    let service = R2Verifier::new(client.clone(), vec![entry]);
                    self.place_signature(
                        &signed,
                        &at,
                        edits,
                        content,
                        switch,
                        &name,
                        &fit,
                        Some(held(reference)),
                        Some(&service),
                    );
                }
                _ => {
                    self.place_signature(
                        &signed, &at, edits, content, switch, &name, &fit, None, None,
                    );
                }
            }
            Ok(())
        }

        fn r2_verify_keys(&mut self, client: &Client) -> Result<(), Error> {
            let Some(view) = self.view() else {
                return Ok(());
            };
            let targets = verify::targets(&view.doc);
            let list = client.keys(None)?;
            let items = list
                .keys
                .iter()
                .filter(|entry| {
                    targets
                        .iter()
                        .any(|t| t.alg.as_ref().is_ok_and(|alg| entry.verifies(alg)))
                })
                .map(|entry| {
                    PickItem::new(
                        format!("{}  ({})", entry.reference, entry.kind()),
                        PickAction::R2Verify {
                            reference: entry.reference.clone(),
                        },
                    )
                })
                .collect();
            self.r2_key_picker(
                client,
                format!("Check with a key in r2 ({})", client.url),
                items,
                &list,
                "r2 lists no key that can check what this file carries.".to_string(),
            );
            self.r2.keys = list.keys;
            Ok(())
        }

        fn r2_verify(&mut self, client: &Client, reference: &str) -> Result<(), Error> {
            let Some(view) = self.view() else {
                return Ok(());
            };
            let targets = verify::targets(&view.doc);
            // What the program finds by itself stays; r2 is asked about
            // the rest.
            let mut outcomes = self.verify_outcomes();
            let entry = self
                .r2
                .keys
                .iter()
                .find(|k| k.reference == reference)
                .cloned();
            let Some(entry) = entry else {
                return Err(Error::Request(format!(
                    "{reference} is not in the list r2 gave; list the keys again"
                )));
            };
            let service = R2Verifier::new(client.clone(), vec![entry.clone()]);
            let candidate = [held(reference)];
            let mut asked = false;
            for (target, outcome) in targets.iter().zip(&mut outcomes) {
                let fits = target.alg.as_ref().is_ok_and(|alg| entry.verifies(alg));
                if outcome.ok == Some(true) || !fits {
                    continue;
                }
                asked = true;
                let checked = verify::check_target(&service, target, &candidate);
                if let Some(error) = service.take_error() {
                    return Err(error);
                }
                *outcome = checked;
            }
            if !asked {
                self.message = Some(format!(
                    "nothing left to check with {reference}: it fits no signature that is \
                     still unverified"
                ));
            }
            self.show_outcomes(outcomes);
            Ok(())
        }
    }
}
