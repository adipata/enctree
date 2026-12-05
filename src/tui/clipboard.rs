//! Where copied text goes. The interface talks to a [`Clipboard`]; the
//! binary installs the system one, tests and builds without the
//! `clipboard` feature keep text in memory.

pub trait Clipboard {
    /// The text on the clipboard, if it holds text.
    fn get(&mut self) -> Option<String>;
    fn set(&mut self, text: &str);
}

/// A clipboard that only this program sees.
#[derive(Debug, Default)]
pub struct MemoryClipboard(Option<String>);

impl Clipboard for MemoryClipboard {
    fn get(&mut self) -> Option<String> {
        self.0.clone()
    }

    fn set(&mut self, text: &str) {
        self.0 = Some(text.to_string());
    }
}

/// The system clipboard, connected on first use. Where there is none (no
/// display, a bare console) text stays in memory instead.
#[cfg(feature = "clipboard")]
#[derive(Default)]
pub struct SystemClipboard {
    system: Option<arboard::Clipboard>,
    tried: bool,
    memory: MemoryClipboard,
}

#[cfg(feature = "clipboard")]
impl SystemClipboard {
    fn system(&mut self) -> Option<&mut arboard::Clipboard> {
        if !self.tried {
            self.tried = true;
            self.system = arboard::Clipboard::new().ok();
        }
        self.system.as_mut()
    }
}

#[cfg(feature = "clipboard")]
impl Clipboard for SystemClipboard {
    fn get(&mut self) -> Option<String> {
        match self.system().map(|c| c.get_text()) {
            Some(Ok(text)) => Some(text),
            // Connected, but holding no text.
            Some(Err(arboard::Error::ContentNotAvailable)) => None,
            _ => self.memory.get(),
        }
    }

    fn set(&mut self, text: &str) {
        // Kept in memory as well: a clipboard that cannot be reached must
        // not lose the copy.
        self.memory.set(text);
        if let Some(system) = self.system() {
            let _ = system.set_text(text);
        }
    }
}
