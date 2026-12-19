//! Drawing. Reads the state in [`App`]; the only state it writes back is
//! scroll positions and pane geometry.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, Paragraph, Wrap};

use super::app::{App, DocView, Focus, Mode, Picker};
use super::editing::Input;
use crate::core::render::printable;
use crate::core::{Document, InterpChoice, Origin, Severity, Value, Verification};
use crate::registry::Registry;

/// Hex pane: header (and end-of-contents) bytes of the selected node.
pub const HEADER_STYLE: Style = Style::new().fg(Color::Black).bg(Color::Yellow);
/// Hex pane: content bytes of the selected node.
pub const CONTENT_STYLE: Style = Style::new().fg(Color::Black).bg(Color::Cyan);

const DIM: Style = Style::new().fg(Color::DarkGray);
const TYPE_STYLE: Style = Style::new().fg(Color::Cyan);
const KEY_STYLE: Style = Style::new().fg(Color::DarkGray);
/// Tree: what an interpretation reads a value as.
const MEANING_STYLE: Style = Style::new().fg(Color::Green);

/// At most `max` characters of the first line of `text`.
fn first_chars(text: &str, max: usize) -> &str {
    let line = text.lines().next().unwrap_or("");
    match line.char_indices().nth(max) {
        Some((end, _)) => &line[..end],
        None => line,
    }
}
/// Tree: the mark on nodes changed since the last save.
const MODIFIED_STYLE: Style = Style::new().fg(Color::Magenta);
/// Tree: rows that match the search.
pub const HIT_STYLE: Style = Style::new().fg(Color::Yellow);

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

fn pane(title: &str, focused: bool) -> Block<'static> {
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
    let hex_title = match app.view() {
        Some(view) => hex_title(&app.registry, view),
        None => "Hex".to_string(),
    };
    let hex_block = pane(&hex_title, focus == Focus::Hex);
    let tree_inner = tree_block.inner(tree_area);
    let detail_inner = detail_block.inner(detail_area);
    let hex_inner = hex_block.inner(hex_area);
    frame.render_widget(tree_block, tree_area);
    frame.render_widget(detail_block, detail_area);
    frame.render_widget(hex_block, hex_area);

    let active = app.active;
    let registry = &app.registry;
    if let Some(view) = app.views.get_mut(active) {
        let (per_row, ascii) = hex_layout(hex_inner.width);
        view.sync_scroll(
            usize::from(tree_inner.height),
            usize::from(hex_inner.height),
            per_row,
        );
        draw_tree(frame, view, registry, tree_inner, focus == Focus::Tree);
        draw_detail(frame, view, registry, detail_inner);
        draw_hex(frame, view, hex_inner, focus == Focus::Hex, ascii);
        draw_status(
            frame,
            view,
            registry,
            &app.mode,
            app.message.as_deref(),
            status_area,
        );
    }

    match &mut app.mode {
        Mode::Help { scroll, max_scroll } => draw_help(frame, scroll, max_scroll),
        Mode::About => draw_about(frame),
        Mode::Picker(picker) => draw_picker(frame, picker),
        Mode::Input(input) => draw_input(frame, input),
        Mode::Notice { title, lines } => draw_notice(frame, title, lines),
        _ => {}
    }
}

/// `Hex`, or inside a nested document the way down to it:
/// `Hex · PEM CERTIFICATE › BER`.
fn hex_title(registry: &Registry, view: &DocView) -> String {
    let Some(path) = view.selected.as_ref().filter(|p| p.depth() > 0) else {
        return "Hex".to_string();
    };
    let mut parts = Vec::new();
    for (i, &host) in path.hosts.iter().enumerate() {
        if let Some(layer) = view.doc.layer(&path.hosts[..i]) {
            parts.push(registry.type_name(layer, host));
        }
    }
    let format = registry.format(view.layer().format);
    parts.push(format.map_or("?", |f| f.name()).to_string());
    format!("Hex · {}", parts.join(" › "))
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

fn draw_tree(frame: &mut Frame, view: &DocView, registry: &Registry, area: Rect, focused: bool) {
    if view.rows().is_empty() {
        let hint = "(empty)  press a to add an element";
        frame.render_widget(Paragraph::new(Span::styled(hint, DIM)), area);
        return;
    }
    let lines: Vec<Line> = view
        .rows()
        .iter()
        .skip(view.tree_scroll)
        .take(usize::from(area.height))
        .filter_map(|row| {
            let (layer, node) = view.doc.resolve(&row.path)?;
            let id = row.path.id;
            let marker = if !view.doc.has_children(&row.path) {
                "• "
            } else if view.is_expanded(&row.path) {
                "▾ "
            } else {
                "▸ "
            };
            let mut spans = vec![Span::raw("  ".repeat(row.depth)), Span::styled(marker, DIM)];
            if let Some(label) = &node.label {
                spans.push(Span::raw(format!("{}  ", label.name)));
            }
            spans.push(Span::styled(registry.type_name(layer, id), TYPE_STYLE));
            let special = registry
                .format(layer.format)
                .and_then(|f| f.summary(layer, id));
            let meaning = node.label.as_ref().and_then(|l| l.meaning.as_deref());
            if let Some(summary) = special {
                spans.push(Span::raw(format!("  {summary}")));
            } else if node.value == Value::Container {
                spans.push(Span::styled(format!(" ({})", node.children.len()), DIM));
            } else if !(meaning.is_some() && node.value == Value::Bytes) {
                // Bytes an interpretation can read are shown as read.
                let summary = layer.value_summary(id);
                if !summary.is_empty() {
                    spans.push(Span::raw(format!("  {summary}")));
                }
            }
            if let Some(meaning) = meaning {
                spans.push(Span::styled(
                    format!("  {}", printable(first_chars(meaning, 80))),
                    MEANING_STYLE,
                ));
            }
            // What the content was decoded as; a guess carries a `?`.
            if let Some(embedded) = &node.embedded {
                let name = registry
                    .format(embedded.doc.format)
                    .map_or("?", |f| f.name());
                let guess = if embedded.origin == Origin::Suggested {
                    "?"
                } else {
                    ""
                };
                spans.push(Span::styled(format!("  → {name}{guess}"), DIM));
            }
            if node.modified {
                spans.push(Span::styled(" *", MODIFIED_STYLE));
            }
            if let Some(severity) = layer.subtree_severity(id) {
                spans.push(Span::styled(
                    format!(" {}", severity_mark(severity)),
                    severity_style(severity),
                ));
            }
            let mut line = Line::from(spans);
            if view.is_hit(&row.path) {
                // The whole row, over the colours of its parts.
                for span in &mut line.spans {
                    span.style = span.style.patch(HIT_STYLE);
                }
            }
            if view.selected.as_ref() == Some(&row.path) {
                // Reversed when the tree has focus, a quieter bar otherwise.
                line = if focused {
                    line.patch_style(Style::new().add_modifier(Modifier::REVERSED))
                } else {
                    line.patch_style(Style::new().bg(Color::DarkGray).fg(Color::White))
                };
            }
            Some(line)
        })
        .collect();
    frame.render_widget(Paragraph::new(lines), area);
}

fn draw_detail(frame: &mut Frame, view: &mut DocView, registry: &Registry, area: Rect) {
    let Some((layer, node)) = view.selected_node() else {
        return;
    };
    let id = view
        .selected
        .as_ref()
        .map(|p| p.id)
        .unwrap_or_else(|| layer.roots[0]);
    let format = registry.format(layer.format);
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
        registry.type_name(layer, id),
        TYPE_STYLE.add_modifier(Modifier::BOLD),
    ));
    let mut lines = vec![Line::from(title)];
    if let Some(description) = node.label.as_ref().and_then(|l| l.description.clone()) {
        lines.push(field("part", description));
    }
    if let Some(kind) = layer.interp.active.iter().find(|(root, _)| *root == id) {
        let name = registry.kind_name(layer.format, kind.1).unwrap_or(kind.1);
        let by = match layer.interp.choice {
            InterpChoice::Host(_) => "named by what carries it",
            InterpChoice::User(_) => "chosen",
            _ => "detected",
        };
        lines.push(field("read as", format!("{name} · {by}")));
    }
    if let Some(meaning) = node.label.as_ref().and_then(|l| l.meaning.clone()) {
        lines.push(field("means", printable(&meaning)));
    }

    for (name, value) in layer.value_details(id) {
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
        for (name, value) in format.header_details(layer, id) {
            lines.push(field(name, value));
        }
    }
    if node.modified {
        lines.push(field("edited", "not saved yet".to_string()));
    }
    if let Some(embedded) = &node.embedded {
        lines.push(field(
            "nested",
            format!(
                "{} · {} · {}",
                registry.describe_embedded(embedded),
                plural(embedded.doc.buffer.len(), "byte"),
                embedded.origin.label()
            ),
        ));
    }

    // Three separate verdicts. Valid is against the rule set of the
    // format and those of the interpretation; verified is what `V` found
    // for the signatures at or under the node.
    let good = Style::new().fg(Color::Green);
    let decoded = match layer.subtree_severity(id) {
        Some(Severity::Error) => Span::styled("✗", severity_style(Severity::Error)),
        _ => Span::styled("✓", good),
    };
    let mut verdicts = vec![
        Span::styled("decoded ", KEY_STYLE),
        decoded,
        Span::styled("   valid ", KEY_STYLE),
    ];
    let mut sets = Vec::new();
    if let Some(name) = registry.rule_set_name(layer) {
        sets.push((name, layer.subtree_invalid(id)));
    }
    if layer.kind_of(id).is_some() {
        let broken = layer.subtree_misread(id);
        sets.extend(
            layer
                .interp
                .rule_sets
                .iter()
                .map(|(_, name)| (*name, broken)),
        );
    }
    if sets.is_empty() {
        verdicts.push(Span::raw("–"));
    }
    for (i, (name, broken)) in sets.into_iter().enumerate() {
        if i > 0 {
            verdicts.push(Span::raw(" "));
        }
        verdicts.push(if broken {
            Span::styled(format!("✗ {name}"), severity_style(Severity::Warning))
        } else {
            Span::styled(format!("✓ {name}"), good)
        });
    }
    let checked: Vec<&Verification> = layer
        .verified
        .iter()
        .filter(|v| v.node == id || layer.ancestors(v.node).any(|a| a == id))
        .collect();
    verdicts.push(Span::styled("   verified ", KEY_STYLE));
    verdicts.push(match checked.as_slice() {
        [] => Span::raw("–"),
        all if all.iter().any(|v| v.ok == Some(false)) => {
            Span::styled("✗", severity_style(Severity::Error))
        }
        all if all.iter().all(|v| v.ok == Some(true)) => Span::styled("✓", good),
        _ => Span::styled("? not checked", DIM),
    });
    lines.push(Line::from(verdicts));
    for v in checked.iter().filter(|v| v.node == id) {
        let (mark, style) = match v.ok {
            Some(true) => ("✓ verified ", good),
            Some(false) => ("✗ verified ", severity_style(Severity::Error)),
            None => ("? verified ", DIM),
        };
        lines.push(Line::from(vec![
            Span::styled(mark, style),
            Span::raw(v.message.clone()),
        ]));
    }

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

    // Scroll only as far as there is text below the pane. Wrapped lines
    // count as the rows they take at this width.
    let detail = Paragraph::new(lines).wrap(Wrap { trim: false });
    let rows = detail.line_count(area.width);
    let max_scroll = rows.saturating_sub(usize::from(area.height));
    view.detail_scroll = view
        .detail_scroll
        .min(max_scroll.min(usize::from(u16::MAX)) as u16);
    frame.render_widget(detail.scroll((view.detail_scroll, 0)), area);
}

#[allow(clippy::needless_range_loop)] // offsets drive styling as well as indexing
fn draw_hex(frame: &mut Frame, view: &DocView, area: Rect, focused: bool, ascii: bool) {
    let buffer = &view.layer().buffer;
    if buffer.is_empty() {
        frame.render_widget(Paragraph::new(Span::styled("(no bytes)", DIM)), area);
        return;
    }
    let per_row = view.bytes_per_row;
    let span = view.selected_node().map(|(_, node)| node.span);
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

/// `PEM`, or for wrapped text what it carries: `BER · from hex`.
fn describe_doc(registry: &Registry, doc: &Document) -> String {
    let name = |d: &Document| registry.format(d.format).map_or("?", |f| f.name());
    let wrapped = doc
        .roots
        .first()
        .and_then(|&root| doc.node(root).embedded.as_ref())
        .filter(|e| e.origin == Origin::Wrapper && doc.format == crate::format::raw::ID);
    match wrapped {
        Some(embedded) => {
            let mut text = name(&embedded.doc).to_string();
            for step in &embedded.steps {
                text.push_str(&format!(" · from {}", step.wrapper.0));
            }
            text
        }
        None => name(doc).to_string(),
    }
}

fn draw_status(
    frame: &mut Frame,
    view: &DocView,
    registry: &Registry,
    mode: &Mode,
    message: Option<&str>,
    area: Rect,
) {
    let doc = &view.doc;
    let mut spans = Vec::new();
    let mut hints = "? help  Enter edit  a add  / search  q quit ";
    let hit_count = |spans: &mut Vec<Span>| {
        let total = view.hits().len();
        let text = match view.current_hit() {
            _ if total == 0 => "no matches".to_string(),
            Some(i) => format!("{} of {total}", i + 1),
            None if total == 1 => "1 match".to_string(),
            None => format!("{total} matches"),
        };
        spans.push(Span::styled(text, HIT_STYLE));
    };
    match mode {
        Mode::Search { input, .. } => {
            spans.push(Span::raw(format!(" /{input}█  ")));
            if !input.trim().is_empty() {
                hit_count(&mut spans);
            }
            hints = "Enter keep  Esc cancel ";
        }
        Mode::Goto { input } => {
            spans.push(Span::raw(format!(" go to offset: {input}█")));
            hints = "decimal or 0x hex  Enter go  Esc cancel ";
        }
        Mode::Confirm(confirm) => {
            spans.push(Span::styled(format!(" {}", confirm.question), HIT_STYLE));
            hints = "y yes  any other key no ";
        }
        _ if message.is_some() => {
            spans.push(Span::styled(
                format!(" {}", message.unwrap_or_default()),
                HIT_STYLE,
            ));
        }
        _ => {
            let mut parts = Vec::new();
            // What the layer under the cursor is read as.
            let layer = view.layer();
            let kind = view
                .selected
                .as_ref()
                .and_then(|path| layer.kind_of(path.id))
                .or(layer.interp.active.first().map(|(_, kind)| *kind));
            parts.extend(
                kind.and_then(|kind| registry.kind_name(layer.format, kind))
                    .map(str::to_string),
            );
            parts.push(describe_doc(registry, doc));
            parts.push(plural(doc.buffer.len(), "byte"));
            if doc.canonical {
                parts.push("canonical edits".to_string());
            }
            spans.push(Span::raw(format!(" {}", parts.join(" · "))));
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
            if !view.query.is_empty() {
                spans.push(Span::raw(format!(" · /{}  ", view.query)));
                hit_count(&mut spans);
                hints = "n next  N previous  Esc clear ";
            }
        }
    }
    let used: usize = spans.iter().map(|s| s.content.chars().count()).sum();
    let pad = usize::from(area.width).saturating_sub(used + hints.chars().count());
    spans.push(Span::raw(" ".repeat(pad)));
    spans.push(Span::styled(hints, DIM));
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

const HELP: &[(&str, &str)] = &[
    ("↑ ↓ ← →", "Move; collapse or parent; expand or child"),
    ("PgUp PgDn Home End", "Page, first, last"),
    ("Shift+→ / Shift+←", "Expand / collapse the whole subtree"),
    ("Tab / Shift+Tab", "Cycle focus: tree, detail, hex"),
    ("Alt+← Alt+→ or , .", "Previous / next file"),
    ("Alt+1..9", "Switch to that file"),
    ("Ctrl+O Ctrl+N", "Open a file, new file"),
    ("Ctrl+S / S", "Save / save as (binary, PEM, Base64, hex)"),
    ("Ctrl+W", "Close file"),
    ("Enter or e / E", "Edit the value / choose an editor"),
    ("t", "Change the tag, key or label"),
    ("c / C", "Canonicalise the node / canonical form for edits"),
    ("v", "Validate: list every problem in the file"),
    ("V", "Verify signatures and MACs with the keys at hand"),
    ("s", "Sign a changed certificate, request or CRL again"),
    ("a / i / o", "Add inside / before / after"),
    ("d", "Delete the node"),
    ("Alt+↑ Alt+↓ or K J", "Move the node among its siblings"),
    ("y / Y", "Copy the node / copy as hex, PEM, ..."),
    ("p / P", "Paste after / inside"),
    ("l / w", "Load from a file / write node: bytes or text dump"),
    ("u / Ctrl+R", "Undo / redo"),
    ("/", "Search names, types, values, OID names, hex bytes"),
    ("n / N", "Next / previous search hit"),
    ("g", "Go to offset (decimal or 0x hex)"),
    ("x", "Decode content as... (or remove it)"),
    ("f", "Choose how the file is read, and what as"),
    ("?", "This help"),
    ("A", "About: version"),
    ("q", "Quit"),
    ("", ""),
    (
        "In the hex pane",
        "arrows move the byte cursor and select the deepest node covering that byte",
    ),
];

/// A rectangle of at most the given size in the middle of the screen.
fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let width = width.min(area.width);
    let height = height.min(area.height);
    Rect {
        x: area.x + (area.width - width) / 2,
        y: area.y + (area.height - height) / 2,
        width,
        height,
    }
}

fn draw_picker(frame: &mut Frame, picker: &Picker) {
    let shown = picker.shown();
    let label_width = picker
        .items
        .iter()
        .map(|i| i.label.chars().count())
        .max()
        .unwrap_or(0)
        .max(12);
    let width = (label_width + 26).max(picker.title.chars().count() + 4);
    let extra = if picker.filter.is_some() { 4 } else { 3 };
    let popup = centered(
        frame.area(),
        width.min(usize::from(u16::MAX)) as u16,
        (picker.items.len() + extra).min(usize::from(u16::MAX)) as u16,
    );
    let visible = usize::from(popup.height.saturating_sub(extra as u16)).max(1);
    let first = (picker.selected + 1).saturating_sub(visible);
    let mut lines: Vec<Line> = Vec::new();
    if let Some(filter) = &picker.filter {
        lines.push(Line::from(vec![
            Span::styled(" Filter: ", DIM),
            Span::raw(format!("{filter}▏")),
        ]));
    }
    lines.extend(
        shown
            .iter()
            .enumerate()
            .skip(first)
            .take(visible)
            .map(|(row, &index)| {
                let item = &picker.items[index];
                let line = Line::from(vec![
                    Span::raw(format!(" {:<label_width$}  ", item.label)),
                    Span::styled(item.note, DIM),
                ]);
                if row == picker.selected {
                    line.patch_style(Style::new().add_modifier(Modifier::REVERSED))
                } else {
                    line
                }
            }),
    );
    if shown.is_empty() {
        lines.push(Line::styled(" nothing matches", DIM));
    }
    lines.push(Line::styled(
        if picker.filter.is_some() {
            " Type to filter  Enter choose  Esc cancel"
        } else {
            " Enter choose  Esc cancel"
        },
        DIM,
    ));
    frame.render_widget(Clear, popup);
    frame.render_widget(
        Paragraph::new(lines).block(Block::bordered().title(format!(" {} ", picker.title))),
        popup,
    );
}

/// A message in a box of its own, wrapped.
fn draw_notice(frame: &mut Frame, title: &str, lines: &[String]) {
    let area = frame.area();
    let width = area.width.saturating_sub(4).clamp(20, 78);
    let inner = usize::from(width.saturating_sub(4)).max(1);
    let rows: usize = lines
        .iter()
        .map(|line| line.chars().count().div_ceil(inner).max(1))
        .sum();
    let popup = centered(area, width, (rows + 4).min(usize::from(u16::MAX)) as u16);
    let mut text: Vec<Line> = lines.iter().map(|l| Line::raw(format!(" {l}"))).collect();
    text.push(Line::raw(""));
    text.push(Line::styled(" Any key closes", DIM));
    frame.render_widget(Clear, popup);
    frame.render_widget(
        Paragraph::new(text)
            .wrap(ratatui::widgets::Wrap { trim: false })
            .block(Block::bordered().title(format!(" {title} "))),
        popup,
    );
}

/// The box a value, a file name or a label is typed in.
fn draw_input(frame: &mut Frame, input: &Input) {
    let area = frame.area();
    let width = area.width.saturating_sub(4).clamp(20, 78);
    let inner = usize::from(width.saturating_sub(4)).max(1);
    // The text in rows of the inner width, with room for the cursor after
    // the last character.
    let chars: Vec<char> = input.text.chars().collect();
    let rows = (chars.len() / inner + 1).max(1);
    let shown = rows.min(8);
    let cursor_row = input.cursor / inner;
    let first = (cursor_row + 1).saturating_sub(shown);
    let cursor_style = Style::new().add_modifier(Modifier::REVERSED);
    let mut lines: Vec<Line> = (first..first + shown)
        .map(|row| {
            let start = row * inner;
            let mut spans = vec![Span::raw(" ")];
            for i in start..(start + inner).min(chars.len() + 1) {
                let c = chars.get(i).copied().unwrap_or(' ');
                let style = if i == input.cursor {
                    cursor_style
                } else {
                    Style::new()
                };
                spans.push(Span::styled(c.to_string(), style));
            }
            Line::from(spans)
        })
        .collect();
    match &input.error {
        Some(error) => lines.push(Line::styled(
            format!(" {error}"),
            severity_style(Severity::Error),
        )),
        None => lines.push(Line::styled(format!(" {}", input.hint), DIM)),
    }
    lines.push(Line::styled(
        " Enter accept  Esc cancel  Ctrl+U clear  Ctrl+V paste",
        DIM,
    ));
    let popup = centered(area, width, lines.len() as u16 + 2);
    frame.render_widget(Clear, popup);
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(Block::bordered().title(format!(" {} ", input.title))),
        popup,
    );
}

/// The version Cargo built this binary as, so it always matches
/// `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The About box logo. Lines are padded to one width, so centring each
/// keeps them lined up.
const LOGO: &[&str] = &[
    r"   __",
    r"o-''|\_____/)",
    r" \_/|_)     )",
    r"    \  __  /",
    r"    (_/ (_/    Woof!",
];

fn draw_about(frame: &mut Frame) {
    let width = LOGO.iter().map(|l| l.chars().count()).max().unwrap_or(0);
    let mut lines: Vec<Line> = vec![Line::from("")];
    lines.extend(
        LOGO.iter()
            .map(|l| Line::from(Span::styled(format!("{l:<width$}"), TYPE_STYLE)).centered()),
    );
    lines.extend([
        Line::from(""),
        Line::from(Span::styled("enctree", TYPE_STYLE)).centered(),
        Line::from(format!("Version {VERSION}")).centered(),
        Line::from(""),
        Line::from("Press any key to close").centered(),
    ]);
    let popup = centered(frame.area(), 34, lines.len() as u16 + 2);
    frame.render_widget(Clear, popup);
    frame.render_widget(
        Paragraph::new(lines).block(Block::bordered().title(" About ")),
        popup,
    );
}

/// Splits `text` into lines of at most `width` characters, at spaces where
/// it can and inside a word only where the word alone is wider.
fn wrap_words(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let mut lines = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        let mut word: Vec<char> = word.chars().collect();
        let used = line.chars().count();
        if used > 0 && used + 1 + word.len() <= width {
            line.push(' ');
            line.extend(&word);
            continue;
        }
        if used > 0 {
            lines.push(std::mem::take(&mut line));
        }
        while word.len() > width {
            lines.push(word.drain(..width).collect());
        }
        line = word.into_iter().collect();
    }
    if !line.is_empty() || lines.is_empty() {
        lines.push(line);
    }
    lines
}

/// The key list: as wide as the screen allows, with descriptions that do
/// not fit wrapped onto more lines under their own column, and scrolled
/// when it is still taller than the screen.
fn draw_help(frame: &mut Frame, scroll: &mut u16, max_scroll: &mut u16) {
    let area = frame.area();
    let key_width = HELP
        .iter()
        .map(|(k, _)| k.chars().count())
        .max()
        .unwrap_or(0);
    // Descriptions longer than this wrap even where the screen is wider, so
    // that one long note does not make the whole box wide.
    let action_width = HELP
        .iter()
        .map(|(_, a)| a.chars().count())
        .max()
        .unwrap_or(0)
        .min(52);
    // " keys  action " in each column.
    let cell_width = key_width + action_width + 4;
    // Leave a margin round the box where the screen has room for one.
    let max_width = usize::from(area.width.saturating_sub(4).max(area.width.min(40)));
    let max_height = usize::from(area.height.saturating_sub(2).max(area.height.min(10)));
    let max_inner = max_width.saturating_sub(2);

    let cell = |keys: &str, action: &str, width: usize| {
        vec![
            Span::styled(format!(" {keys:<key_width$}  "), TYPE_STYLE),
            Span::raw(format!("{action:<width$} ")),
        ]
    };
    // The lines of one column: each description wrapped to what is left
    // beside the keys, its keys on its first line only.
    let column = |entries: &[(&str, &str)], inner: usize| -> Vec<Vec<Span<'static>>> {
        let wrap_width = inner.saturating_sub(key_width + 4).max(10);
        entries
            .iter()
            .flat_map(|(keys, action)| {
                wrap_words(action, wrap_width)
                    .into_iter()
                    .enumerate()
                    .map(|(i, part)| cell(if i == 0 { keys } else { "" }, &part, wrap_width))
                    .collect::<Vec<_>>()
            })
            .collect()
    };
    // Two columns side by side where one would be taller than the screen
    // and two fit across it with room for the descriptions.
    let half = max_inner.saturating_sub(1) / 2;
    let two = HELP.len() + 2 > max_height && half >= key_width + 4 + 40;
    let (lines, inner_width): (Vec<Line>, usize) = if two {
        let inner = cell_width.min(half);
        let (left, right) = HELP.split_at(HELP.len().div_ceil(2));
        let left = column(left, inner);
        let right = column(right, inner);
        let lines = (0..left.len().max(right.len()))
            .map(|row| {
                let mut spans = left
                    .get(row)
                    .cloned()
                    .unwrap_or_else(|| vec![Span::raw(" ".repeat(inner))]);
                spans.push(Span::styled("│", DIM));
                spans.extend(right.get(row).cloned().unwrap_or_default());
                Line::from(spans)
            })
            .collect();
        (lines, 2 * inner + 1)
    } else {
        let inner = cell_width.min(max_inner);
        let lines = column(HELP, inner).into_iter().map(Line::from).collect();
        (lines, inner)
    };

    let height = (lines.len() + 2).min(max_height);
    let visible = height.saturating_sub(2);
    *max_scroll = lines
        .len()
        .saturating_sub(visible)
        .min(usize::from(u16::MAX)) as u16;
    *scroll = (*scroll).min(*max_scroll);
    let mut block = Block::bordered().title(" Keys ");
    if *max_scroll > 0 {
        let shown = (usize::from(*scroll) + visible).min(lines.len());
        block = block.title_bottom(Line::styled(
            format!(" {shown}/{}  ↑ ↓ PgUp PgDn scroll  Esc close ", lines.len()),
            DIM,
        ));
    }
    let popup = centered(
        area,
        (inner_width + 2).min(usize::from(u16::MAX)) as u16,
        height.min(usize::from(u16::MAX)) as u16,
    );
    frame.render_widget(Clear, popup);
    frame.render_widget(
        Paragraph::new(lines).block(block).scroll((*scroll, 0)),
        popup,
    );
}
