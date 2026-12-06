# enctree

Notes for working in this repository.

## ratatui: unstable feature in use

`Cargo.toml` enables ratatui's `unstable-rendered-line-info` feature. The
Detail pane uses `Paragraph::line_count` from it (`draw_detail` in
`src/tui/ui.rs`) to measure its wrapped text, so that scrolling stops when
the last line reaches the bottom of the pane.

The API is flagged unstable upstream
(https://github.com/ratatui/ratatui/issues/293) and may change or move in a
future release. When upgrading ratatui:

- Expect a possible compile error at `line_count` and adjust the call.
- If the feature is stabilised, drop the feature flag from `Cargo.toml`.
- Keep using ratatui's own measurement rather than a hand-written wrap
  count, so the count always matches what is drawn.
- `detail_scrolls_only_past_what_fits` in `tests/tui.rs` covers the
  behaviour.
