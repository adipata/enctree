//! Full-screen terminal interface: tabs, tree, detail and hex panes.

pub mod app;
pub mod clipboard;
pub mod editing;
mod semantic;
pub mod ui;

use std::io;
use std::time::Duration;

use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

pub use app::{App, DocView, Focus, Mode, Picker};
pub use editing::{Confirm, Input};

/// Runs the interface until the user quits. The terminal is restored on
/// return and on panic.
pub fn run(mut app: App) -> io::Result<()> {
    let mut terminal = ratatui::init();
    let result = (|| {
        while !app.quit {
            terminal.draw(|frame| ui::draw(frame, &mut app))?;
            if let Event::Key(mut key) = event::read()?
                && key.kind != KeyEventKind::Release
            {
                // A terminal that sends Option or Alt as an Esc prefix
                // writes Alt+↑ as Esc Esc [ A, which is read as Esc and
                // then ↑. Nobody types that fast, so an arrow already
                // waiting behind an Esc is taken as Alt+arrow.
                if is_bare_esc(&key)
                    && event::poll(Duration::ZERO)?
                    && let Event::Key(next) = event::read()?
                    && next.kind != KeyEventKind::Release
                {
                    match meta_arrow(next) {
                        Some(arrow) => key = arrow,
                        None => {
                            app.handle_key(key);
                            key = next;
                        }
                    }
                }
                app.handle_key(key);
            }
        }
        Ok(())
    })();
    ratatui::restore();
    result
}

fn is_bare_esc(key: &KeyEvent) -> bool {
    key.code == KeyCode::Esc && key.modifiers.is_empty()
}

/// The key that follows an Esc in the same burst of input, as Alt+arrow if
/// it is an arrow key.
fn meta_arrow(mut next: KeyEvent) -> Option<KeyEvent> {
    matches!(
        next.code,
        KeyCode::Up | KeyCode::Down | KeyCode::Left | KeyCode::Right
    )
    .then(|| {
        next.modifiers |= KeyModifiers::ALT;
        next
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_arrow_behind_esc_is_alt_arrow() {
        let up = meta_arrow(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE)).unwrap();
        assert_eq!(up.code, KeyCode::Up);
        assert_eq!(up.modifiers, KeyModifiers::ALT);
        assert!(meta_arrow(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE)).is_none());
        assert!(is_bare_esc(&KeyEvent::new(
            KeyCode::Esc,
            KeyModifiers::NONE
        )));
        assert!(!is_bare_esc(&KeyEvent::new(
            KeyCode::Esc,
            KeyModifiers::ALT
        )));
    }
}
