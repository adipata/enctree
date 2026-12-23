//! Full-screen terminal interface: tabs, tree, detail and hex panes.

pub mod app;
pub mod clipboard;
pub mod editing;
mod r2;
mod semantic;
mod signing;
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
            // What was announced in the frame just drawn ("waiting for
            // r2…") is done now, before the next key is read.
            if app.run_pending() {
                continue;
            }
            let Some(key) = read_key()? else { continue };
            if !is_bare_esc(&key) {
                app.handle_key(key);
                continue;
            }
            // A terminal that sends Option or Alt as an Esc prefix writes
            // Alt+↑ as Esc Esc [ A. crossterm reads that as Esc, `[`, `A`.
            // Nobody types that fast, so keys already waiting behind an
            // Esc are looked at together.
            let mut burst = vec![key];
            while burst.len() < 3 && event::poll(Duration::ZERO)? {
                burst.extend(read_key()?);
            }
            match meta_arrow(&burst) {
                Some(arrow) => app.handle_key(arrow),
                None => burst.into_iter().for_each(|key| app.handle_key(key)),
            }
        }
        Ok(())
    })();
    ratatui::restore();
    result
}

/// The next event, if it is a key going down.
fn read_key() -> io::Result<Option<KeyEvent>> {
    Ok(match event::read()? {
        Event::Key(key) if key.kind != KeyEventKind::Release => Some(key),
        _ => None,
    })
}

fn is_bare_esc(key: &KeyEvent) -> bool {
    key.code == KeyCode::Esc && key.modifiers.is_empty()
}

/// Alt+arrow, if that is what the keys that arrived together with an Esc
/// spell: Esc and an arrow, or Esc, `[` and the arrow's letter.
fn meta_arrow(burst: &[KeyEvent]) -> Option<KeyEvent> {
    let code = match burst.iter().map(|key| key.code).collect::<Vec<_>>()[..] {
        [
            KeyCode::Esc,
            code @ (KeyCode::Up | KeyCode::Down | KeyCode::Left | KeyCode::Right),
        ] => code,
        [KeyCode::Esc, KeyCode::Char('['), KeyCode::Char(letter)] => match letter {
            'A' => KeyCode::Up,
            'B' => KeyCode::Down,
            'C' => KeyCode::Right,
            'D' => KeyCode::Left,
            _ => return None,
        },
        _ => return None,
    };
    Some(KeyEvent::new(code, KeyModifiers::ALT))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(codes: &[KeyCode]) -> Vec<KeyEvent> {
        codes
            .iter()
            .map(|code| KeyEvent::new(*code, KeyModifiers::NONE))
            .collect()
    }

    #[test]
    fn arrows_behind_esc_are_alt_arrows() {
        let alt = |code| Some(KeyEvent::new(code, KeyModifiers::ALT));
        let esc = KeyCode::Esc;
        assert_eq!(meta_arrow(&keys(&[esc, KeyCode::Up])), alt(KeyCode::Up));
        for (letter, arrow) in [
            ('A', KeyCode::Up),
            ('B', KeyCode::Down),
            ('C', KeyCode::Right),
            ('D', KeyCode::Left),
        ] {
            let burst = keys(&[esc, KeyCode::Char('['), KeyCode::Char(letter)]);
            assert_eq!(meta_arrow(&burst), alt(arrow));
        }
        assert_eq!(meta_arrow(&keys(&[esc])), None);
        assert_eq!(meta_arrow(&keys(&[esc, KeyCode::Char('q')])), None);
        assert_eq!(
            meta_arrow(&keys(&[esc, KeyCode::Char('['), KeyCode::Char('Z')])),
            None
        );
        assert!(is_bare_esc(&KeyEvent::new(esc, KeyModifiers::NONE)));
        assert!(!is_bare_esc(&KeyEvent::new(esc, KeyModifiers::ALT)));
    }
}
