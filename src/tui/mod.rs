//! Full-screen terminal interface: tabs, tree, detail and hex panes.

pub mod app;
pub mod clipboard;
pub mod editing;
mod semantic;
pub mod ui;

use std::io;

use ratatui::crossterm::event::{self, Event, KeyEventKind};

pub use app::{App, DocView, Focus, Mode, Picker};
pub use editing::{Confirm, Input};

/// Runs the interface until the user quits. The terminal is restored on
/// return and on panic.
pub fn run(mut app: App) -> io::Result<()> {
    let mut terminal = ratatui::init();
    let result = (|| {
        while !app.quit {
            terminal.draw(|frame| ui::draw(frame, &mut app))?;
            if let Event::Key(key) = event::read()?
                && key.kind != KeyEventKind::Release
            {
                app.handle_key(key);
            }
        }
        Ok(())
    })();
    ratatui::restore();
    result
}
