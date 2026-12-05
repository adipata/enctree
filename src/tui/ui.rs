//! Drawing. Reads the state in [`App`]; the only state it writes back is
//! scroll positions and pane geometry.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, Paragraph, Wrap};

use super::app::{App, DocView, Focus};
use crate::core::{Severity, Value};
use crate::format::Format;

/// Hex pane: header (and end-of-contents) bytes of the selected node.
pub const HEADER_STYLE: Style = Style::new().fg(Color::Black).bg(Color::Yellow);
/// Hex pane: content bytes of the selected node.
pub const CONTENT_STYLE: Style = Style::new().fg(Color::Black).bg(Color::Cyan);

const DIM: Style = Style::new().fg(Color::DarkGray);
const TYPE_STYLE: Style = Style::new().fg(Color::Cyan);
const KEY_STYLE: Style = Style::new().fg(Color::DarkGray);

fn severity_style(severity: Severity) -> Style {
    match severity {
        Severity::Error => Style::new().fg(Color::Red),
        Severity::Warning => Style::new().fg(Color::Yellow),
        Severity::Info => Style::new().fg(Color::Blue),
    }
}

fn severity_mark(severity: Severity) -> &'static str {
    match severity {
        Severity::Error => "✗",
        Severity::Warning => "!",
        Severity::Info => "i",
    }
}

fn pane(title: &str, focused: bool) -> Block<'_> {
    let style = if focused {
        Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD)
    } else {
        DIM
    };
    Block::bordered()
        .title(format!(" {title} "))
        .border_style(style)
}

/// Hex row layout for a pane width: bytes per row, and whether the ASCII
/// column is shown. A row takes `8 + 1 + 3n` columns plus `n` for ASCII;
/// sixteen bytes without ASCII are preferred over eight with it.
pub fn hex_layout(width: u16) -> (usize, bool) {
    match width {
        73.. => (16, true),
        57..=72 => (16, false),
        41..=56 => (8, true),
        33..=40 => (8, false),
        _ => (4, width >= 25),
    }
}

pub fn draw(frame: &mut Frame, app: &mut App) {
    let [tabs_area, main_area, status_area] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(3),
        Constraint::Length(1),
    ])
    .areas(frame.area());
    let [tree_area, right_area] =
        Layout::horizontal([Constraint::Percentage(45), Constraint::Percentage(55)])
            .areas(main_area);
    let [detail_area, hex_area] =
        Layout::vertical([Constraint::Percentage(40), Constraint::Percentage(60)])
            .areas(right_area);

    draw_tabs(frame, app, tabs_area);

    let focus = app.focus;
    let tree_block = pane("Tree", focus == Focus::Tree);
    let detail_block = pane("Detail", focus == Focus::Detail);
    let hex_block = pane("Hex", focus == Focus::Hex);
    let tree_inner = tree_block.inner(tree_area);
    let detail_inner = detail_block.inner(detail_area);
    let hex_inner = hex_block.inner(hex_area);
    frame.render_widget(tree_block, tree_area);
    frame.render_widget(detail_block, detail_area);
    frame.render_widget(hex_block, hex_area);

    let active = app.active;
    if let Some(view) = app.views.get_mut(active) {
        let format = app.registry.format(view.doc.format);
        let (per_row, ascii) = hex_layout(hex_inner.width);
        view.sync_scroll(
            usize::from(tree_inner.height),
            usize::from(hex_inner.height),
            per_row,
        );
        draw_tree(frame, view, format, tree_inner, focus == Focus::Tree);
        draw_detail(frame, view, format, detail_inner);
        draw_hex(frame, view, hex_inner, focus == Focus::Hex, ascii);
        draw_status(frame, view, format, status_area);
    }

    if app.show_help {
        draw_help(frame);
    }
}

fn draw_tabs(frame: &mut Frame, app: &App, area: Rect) {
    let mut spans = Vec::new();
    for (i, view) in app.views.iter().enumerate() {
        if i > 0 {
            spans.push(Span::styled("│", DIM));
        }
        let dirty = if view.doc.dirty { "*" } else { "" };
        let text = format!(" {}{} ", view.doc.source.name(), dirty);
        let style = if i == app.active {
            Style::new().add_modifier(Modifier::REVERSED | Modifier::BOLD)
        } else {
            Style::new()
        };
        spans.push(Span::styled(text, style));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn type_name(format: Option<&dyn Format>, view: &DocView, id: crate::core::NodeId) -> String {
    match format {
        Some(f) => f.type_name(view.doc.node(id)),
        None => "?".to_string(),
    }
}

fn draw_tree(
    frame: &mut Frame,
    view: &DocView,
    format: Option<&dyn Format>,
    area: Rect,
    focused: bool,
) {
    if view.rows().is_empty() {
        frame.render_widget(Paragraph::new(Span::styled("(empty)", DIM)), area);
        return;
    }
    let lines: Vec<Line> = view
        .rows()
        .iter()
        .skip(view.tree_scroll)
        .take(usize::from(area.height))
        .map(|row| {
            let node = view.doc.node(row.id);
            let marker = if node.children.is_empty() {
                "• "
            } else if view.is_expanded(row.id) {
                "▾ "
            } else {
                "▸ "
            };
            let mut spans = vec![Span::raw("  ".repeat(row.depth)), Span::styled(marker, DIM)];
            if let Some(label) = &node.label {
                spans.push(Span::raw(format!("{}  ", label.name)));
            }
            spans.push(Span::styled(type_name(format, view, row.id), TYPE_STYLE));
            if node.value == Value::Container {
                spans.push(Span::styled(format!(" ({})", node.children.len()), DIM));
            } else {
                let summary = view.doc.value_summary(row.id);
                if !summary.is_empty() {
                    spans.push(Span::raw(format!("  {summary}")));
                }
            }
            if let Some(severity) = view.doc.subtree_severity(row.id) {
                spans.push(Span::styled(
                    format!(" {}", severity_mark(severity)),
                    severity_style(severity),
                ));
            }
            let mut line = Line::from(spans);
            if view.selected == Some(row.id) {
                // Reversed when the tree has focus, a quieter bar otherwise.
                line = if focused {
                    line.patch_style(Style::new().add_modifier(Modifier::REVERSED))
                } else {
                    line.patch_style(Style::new().bg(Color::DarkGray).fg(Color::White))
                };
            }
            line
        })
        .collect();
    frame.render_widget(Paragraph::new(lines), area);
}

fn draw_detail(frame: &mut Frame, view: &mut DocView, format: Option<&dyn Format>, area: Rect) {
    let Some(id) = view.selected else {
        return;
    };
    let node = view.doc.node(id);
    let field = |name: &str, value: String| {
        Line::from(vec![
            Span::styled(format!("{name:<8}"), KEY_STYLE),
            Span::raw(value),
        ])
    };

    let mut title = Vec::new();
    if let Some(label) = &node.label {
        title.push(Span::styled(
            format!("{}  ", label.name),
            Style::new().add_modifier(Modifier::BOLD),
        ));
    }
    title.push(Span::styled(
        type_name(format, view, id),
        TYPE_STYLE.add_modifier(Modifier::BOLD),
    ));
    let mut lines = vec![Line::from(title)];

    for (name, value) in view.doc.value_details(id) {
        lines.push(field(name, value));
    }
    let span = node.span;
    let mut position = format!(
        "{}  header {}  length {}",
        span.offset, span.header_len, span.content_len
    );
    if span.trailer_len > 0 {
        position.push_str(&format!("  trailer {}", span.trailer_len));
    }
    lines.push(field("offset", position));
    if let Some(format) = format {
        for (name, value) in format.header_details(node) {
            lines.push(field(name, value));
        }
    }

    // Three separate verdicts. Validation rule sets and verification come
    // in later milestones and show as not checked.
    let decoded = match view.doc.subtree_severity(id) {
        Some(Severity::Error) => Span::styled("✗", severity_style(Severity::Error)),
        _ => Span::styled("✓", Style::new().fg(Color::Green)),
    };
    lines.push(Line::from(vec![
        Span::styled("decoded ", KEY_STYLE),
        decoded,
        Span::styled("   valid ", KEY_STYLE),
        Span::raw("–"),
        Span::styled("   verified ", KEY_STYLE),
        Span::raw("–"),
    ]));

    for d in &node.diagnostics {
        lines.push(Line::from(vec![
            Span::styled(
                format!("{} {} ", severity_mark(d.severity), d.severity.label()),
                severity_style(d.severity),
            ),
            Span::styled(format!("{}: ", d.rule_id), KEY_STYLE),
            Span::raw(d.message.clone()),
        ]));
    }

    // Stop scrolling once the last line is at the top.
    let max_scroll = lines.len().saturating_sub(1).min(usize::from(u16::MAX)) as u16;
    view.detail_scroll = view.detail_scroll.min(max_scroll);
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((view.detail_scroll, 0)),
        area,
    );
}

#[allow(clippy::needless_range_loop)] // offsets drive styling as well as indexing
fn draw_hex(frame: &mut Frame, view: &DocView, area: Rect, focused: bool, ascii: bool) {
    let buffer = &view.doc.buffer;
    if buffer.is_empty() {
        frame.render_widget(Paragraph::new(Span::styled("(no bytes)", DIM)), area);
        return;
    }
    let per_row = view.bytes_per_row;
    let span = view.selected.map(|id| view.doc.node(id).span);
    let style_of = |offset: usize| {
        let mut style = match span {
            Some(s) if s.content().contains(&offset) => CONTENT_STYLE,
            Some(s) if s.contains(offset) => HEADER_STYLE,
            _ => Style::new(),
        };
        if focused && offset == view.hex_cursor {
            style = style.add_modifier(Modifier::REVERSED | Modifier::BOLD);
        }
        style
    };

    let first_row = view.hex_scroll;
    let lines: Vec<Line> = (first_row..)
        .take(usize::from(area.height))
        .map_while(|row| {
            let start = row.checked_mul(per_row).filter(|&s| s < buffer.len())?;
            let end = (start + per_row).min(buffer.len());
            let mut spans = vec![Span::styled(format!("{start:08X} "), DIM)];
            for offset in start..end {
                spans.push(Span::styled(
                    format!("{:02X}", buffer[offset]),
                    style_of(offset),
                ));
                // The gap is coloured too when both neighbours belong to
                // the same part of the selected node.
                let gap = if offset + 1 < end
                    && !(focused && (offset == view.hex_cursor || offset + 1 == view.hex_cursor))
                    && style_of(offset) == style_of(offset + 1)
                {
                    style_of(offset)
                } else {
                    Style::new()
                };
                spans.push(Span::styled(" ", gap));
            }
            spans.push(Span::raw("   ".repeat(start + per_row - end)));
            for offset in (start..end).filter(|_| ascii) {
                let b = buffer[offset];
                let c = if (0x20..0x7f).contains(&b) {
                    b as char
                } else {
                    '.'
                };
                spans.push(Span::styled(c.to_string(), style_of(offset)));
            }
            Some(Line::from(spans))
        })
        .collect();
    frame.render_widget(Paragraph::new(lines), area);
}

fn plural(n: usize, word: &str) -> String {
    format!("{n} {word}{}", if n == 1 { "" } else { "s" })
}

fn draw_status(frame: &mut Frame, view: &DocView, format: Option<&dyn Format>, area: Rect) {
    let doc = &view.doc;
    let mut parts = vec![format.map_or("?", |f| f.name()).to_string()];
    if let Some(wrapper) = doc.wrapper {
        parts.push(format!("from {}", wrapper.0));
    }
    parts.push(plural(doc.buffer.len(), "byte"));
    let mut spans = vec![Span::raw(format!(" {}", parts.join(" · ")))];
    for severity in [Severity::Error, Severity::Warning] {
        let n = doc.count(severity);
        if n > 0 {
            spans.push(Span::raw(" · "));
            spans.push(Span::styled(
                plural(n, severity.label()),
                severity_style(severity),
            ));
        }
    }
    let hints = "? help  Tab pane  q quit ";
    let used: usize = spans.iter().map(|s| s.content.chars().count()).sum();
    let pad = usize::from(area.width).saturating_sub(used + hints.chars().count());
    spans.push(Span::raw(" ".repeat(pad)));
    spans.push(Span::styled(hints, DIM));
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

const HELP: &[(&str, &str)] = &[
    ("↑ ↓", "Previous / next node"),
    ("←", "Collapse, or go to parent"),
    ("→", "Expand, or go to first child"),
    ("PgUp PgDn Home End", "Page, first, last"),
    ("Shift+→ / Shift+←", "Expand / collapse the whole subtree"),
    ("Tab / Shift+Tab", "Cycle focus: tree, detail, hex"),
    ("Alt+← Alt+→, Alt+1..9", "Switch file"),
    ("Ctrl+W", "Close file"),
    ("?", "This help"),
    ("q", "Quit"),
    ("", ""),
    ("In the hex pane", "arrows move the byte cursor and select"),
    ("", "the deepest node covering that byte"),
];

fn draw_help(frame: &mut Frame) {
    let area = frame.area();
    let width = 66.min(area.width);
    let height = (HELP.len() as u16 + 2).min(area.height);
    let popup = Rect {
        x: area.x + (area.width - width) / 2,
        y: area.y + (area.height - height) / 2,
        width,
        height,
    };
    let lines: Vec<Line> = HELP
        .iter()
        .map(|(keys, action)| {
            Line::from(vec![
                Span::styled(format!(" {keys:<23}"), TYPE_STYLE),
                Span::raw(*action),
            ])
        })
        .collect();
    frame.render_widget(Clear, popup);
    frame.render_widget(
        Paragraph::new(lines).block(Block::bordered().title(" Keys ")),
        popup,
    );
}
