//! Drawing. Fixed 256-color values: the 16 theme colors change with the
//! terminal theme, so only primary text uses the theme's own foreground.
//! `NO_COLOR` turns colors off.

use std::sync::OnceLock;

use ratatui::Frame;
use ratatui::layout::{Constraint, Flex, Layout, Margin, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Cell, Clear, Paragraph, Row as TableRow, Scrollbar, ScrollbarOrientation,
    ScrollbarState, Table, TableState, Wrap,
};
use scent_core::event::now;
use scent_core::report::{human_bytes, rfc3339};
use scent_core::store::Store;

use crate::app::{self, App, Hit, Mode, Target, Tone, View, ago};
use crate::keys::{self, Action, BINDINGS};

pub const MIN_WIDTH: u16 = 60;
pub const MIN_HEIGHT: u16 = 14;

const TEXT: Color = Color::Reset;
const MUTED: Color = Color::Indexed(245);
const LINE: Color = Color::Indexed(240);
const ACCENT: Color = Color::Indexed(214);
const GOOD: Color = Color::Indexed(35);
const WARN: Color = Color::Indexed(172);
const BAD: Color = Color::Indexed(167);
const INFO: Color = Color::Indexed(37);
const INK: Color = Color::Indexed(16);
const SELECTED_BG: Color = Color::Indexed(237);

fn no_color() -> bool {
    static NO_COLOR: OnceLock<bool> = OnceLock::new();
    *NO_COLOR.get_or_init(|| std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()))
}

fn fg(color: Color) -> Style {
    if no_color() {
        Style::default()
    } else {
        Style::default().fg(color)
    }
}

fn tone(t: Tone) -> Style {
    match t {
        Tone::Plain => fg(TEXT),
        Tone::Muted => fg(MUTED),
        Tone::Good => fg(GOOD),
        Tone::Bad => fg(BAD),
        Tone::Warn => fg(WARN),
        Tone::Accent => fg(ACCENT),
        Tone::Info => fg(INFO),
    }
}

fn badge(text: &str, bg: Color) -> Span<'static> {
    if no_color() {
        Span::styled(
            format!("[{text}]"),
            Style::default().add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            format!(" {text} "),
            Style::default().bg(bg).fg(INK).add_modifier(Modifier::BOLD),
        )
    }
}

fn clean(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn clock(secs: u64) -> String {
    format!(
        "{:02}:{:02}:{:02}",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

/// Spans laid out from `area`'s left edge; each one with a hit becomes a
/// click target.
fn place(app: &mut App, area: Rect, parts: Vec<(Span<'static>, Option<Hit>)>) -> Line<'static> {
    let mut x = area.x;
    let mut spans = Vec::with_capacity(parts.len());
    for (span, hit) in parts {
        let width = (span.width() as u16).min(area.right().saturating_sub(x));
        if let Some(hit) = hit
            && width > 0
        {
            app.hits.push((Rect::new(x, area.y, width, 1), hit));
        }
        x += width;
        spans.push(span);
    }
    Line::from(spans)
}

pub fn draw(frame: &mut Frame, app: &mut App, store: &Store) {
    app.hits.clear();
    let area = frame.area();
    if area.width < MIN_WIDTH || area.height < MIN_HEIGHT {
        frame.render_widget(
            Paragraph::new(format!(
                "Make the terminal at least {MIN_WIDTH} columns by {MIN_HEIGHT} rows. Press q to quit."
            ))
            .wrap(Wrap { trim: true }),
            area,
        );
        return;
    }
    let [header, tabs, strip, body, footer] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(4),
        Constraint::Length(1),
    ])
    .areas(area);
    draw_header(frame, header, app, store);
    draw_tabs(frame, tabs, app);
    draw_strip(frame, strip, app);
    let wide = body.width >= 180;
    let (table_area, detail_area) = if app.details && app.selected_row().is_some() {
        if wide {
            let [t, d] =
                Layout::horizontal([Constraint::Min(80), Constraint::Length(52)]).areas(body);
            (t, Some(d))
        } else {
            let [t, d] = Layout::vertical([
                Constraint::Min(4),
                Constraint::Length(9.min(body.height / 2)),
            ])
            .areas(body);
            (t, Some(d))
        }
    } else {
        (body, None)
    };
    draw_table(frame, table_area, app);
    if let Some(area) = detail_area {
        draw_details(frame, area, app, store);
    }
    draw_footer(frame, footer, app);
    if app.mode == Mode::Help {
        draw_help(frame, area);
    }
}

fn draw_header(frame: &mut Frame, area: Rect, app: &mut App, store: &Store) {
    let elapsed = app.started.elapsed().as_secs();
    let mut spans = vec![
        badge("scent", ACCENT),
        Span::raw(" "),
        Span::styled(
            {
                let target = clean(&app.target);
                let max = usize::from(area.width / 2).max(20);
                if target.chars().count() > max {
                    format!("{}…", target.chars().take(max - 1).collect::<String>())
                } else {
                    target
                }
            },
            fg(TEXT).add_modifier(Modifier::BOLD),
        ),
    ];
    let mut backends: Vec<String> = store
        .sources
        .iter()
        .filter_map(|s| s.info.as_ref().map(|i| i.backend.clone()))
        .collect();
    backends.sort();
    backends.dedup();
    if !backends.is_empty() {
        spans.push(Span::styled(format!("  {}", backends.join("+")), fg(MUTED)));
    }
    if store
        .sources
        .iter()
        .any(|s| s.info.as_ref().is_some_and(|i| !i.privileged))
    {
        spans.push(Span::styled(" (no root)", fg(WARN)));
    }
    if store.sources.len() > 1 {
        let live = store
            .sources
            .iter()
            .filter(|s| s.info.is_some() && !s.finished)
            .count();
        spans.push(Span::styled(
            format!("  {live}/{} pods", store.sources.len()),
            fg(INFO),
        ));
    }
    let (tx_rate, rx_rate) = app.rates();
    spans.push(Span::styled(
        format!(
            "  ↑ {}/s ↓ {}/s",
            human_bytes(tx_rate as u64),
            human_bytes(rx_rate as u64)
        ),
        fg(MUTED),
    ));
    if app.counts.drops > 0 {
        spans.push(Span::styled(
            format!("  {} dropped", app.counts.drops),
            fg(BAD),
        ));
    }
    if !app.status.is_empty() {
        spans.push(Span::styled(format!("  {}", clean(&app.status)), fg(WARN)));
    }
    let right = match (app.replay, app.duration) {
        (true, _) => String::new(),
        (false, Some(d)) => format!("{} / {} ", clock(elapsed), clock(d.as_secs())),
        (false, None) => format!("{} ", clock(elapsed)),
    };
    let left = Line::from(spans);
    let used = left.width() as u16;
    frame.render_widget(Paragraph::new(left), area);
    let state = if app.paused {
        badge("PAUSED", WARN)
    } else if app.replay {
        badge("REPLAY", INFO)
    } else {
        badge("LIVE", GOOD)
    };
    // Buttons for what a person does most: write the request, and the keys.
    let parts = vec![
        (button("e", "Export"), Some(Hit::Action(Action::Export))),
        (Span::raw(" "), None),
        (button("?", "Help"), Some(Hit::Action(Action::Help))),
        (Span::raw("  "), None),
        (Span::styled(right, fg(MUTED)), None),
        (state, Some(Hit::Action(Action::Pause))),
    ];
    let width: u16 = parts.iter().map(|(s, _)| s.width() as u16).sum();
    if used + width + 2 <= area.width {
        let r = Rect {
            x: area.x + area.width - width,
            width,
            ..area
        };
        let line = place(app, r, parts);
        frame.render_widget(Paragraph::new(line), r);
    }
}

/// A key and its label, framed so it reads as clickable.
fn button(key: &str, label: &str) -> Span<'static> {
    let text = format!("[{key}] {label}");
    if no_color() {
        Span::styled(text, Style::default().add_modifier(Modifier::BOLD))
    } else {
        Span::styled(text, fg(ACCENT).add_modifier(Modifier::BOLD))
    }
}

fn draw_tabs(frame: &mut Frame, area: Rect, app: &mut App) {
    let counts = [
        app.counts.destinations,
        app.counts.flows,
        app.counts.processes,
        app.counts.dns,
        app.counts.log,
    ];
    let mut parts = Vec::new();
    for (i, view) in View::ALL.iter().enumerate() {
        let active = *view == app.view;
        let label = format!(" {} {} {} ", i + 1, view.title(app.k8s), counts[i]);
        let style = if active {
            if no_color() {
                Style::default().add_modifier(Modifier::BOLD | Modifier::UNDERLINED)
            } else {
                Style::default()
                    .fg(INK)
                    .bg(ACCENT)
                    .add_modifier(Modifier::BOLD)
            }
        } else {
            fg(MUTED)
        };
        parts.push((Span::styled(label, style), Some(Hit::Tab(i))));
        parts.push((Span::raw(" "), None));
    }
    let line = place(app, area, parts);
    frame.render_widget(Paragraph::new(line), area);
}

/// The summary, and the filters as chips: click one to toggle it.
fn draw_strip(frame: &mut Frame, area: Rect, app: &mut App) {
    let c = app.counts.clone();
    let chip = |text: String, on: bool, color: Color| {
        if on && !no_color() {
            Span::styled(
                text,
                Style::default()
                    .fg(INK)
                    .bg(color)
                    .add_modifier(Modifier::BOLD),
            )
        } else if on {
            Span::styled(text, Style::default().add_modifier(Modifier::REVERSED))
        } else {
            Span::styled(text, fg(color))
        }
    };
    let blocked_color = if c.blocked > 0 { BAD } else { MUTED };
    let mut parts = vec![
        (
            chip(
                format!(" ✘ {} blocked ", c.blocked),
                app.blocked_only,
                blocked_color,
            ),
            Some(Hit::Action(Action::Blocked)),
        ),
        (
            Span::styled(
                format!("  ◐ {} partial", c.partial),
                if c.partial > 0 { fg(WARN) } else { fg(MUTED) },
            ),
            Some(Hit::Action(Action::Blocked)),
        ),
        (
            Span::styled(format!("  ✔ {} allowed", c.allowed), fg(GOOD)),
            None,
        ),
        (
            Span::styled(format!("  … {} pending  ", c.pending), fg(MUTED)),
            None,
        ),
        (
            chip(
                format!(" ⇄ {} ", app.dir.label()),
                app.dir != app::DirMode::Both,
                INFO,
            ),
            Some(Hit::Action(Action::Direction)),
        ),
        (Span::raw(" "), None),
        (
            chip(" external only ".into(), app.external_only, INFO),
            Some(Hit::Action(Action::External)),
        ),
        (Span::raw("  "), None),
    ];
    let filtering = app.mode == Mode::Filter;
    if filtering || !app.filter.is_empty() {
        let mut text = format!("/ {}", clean(&app.filter));
        if filtering {
            text.push('▏');
        }
        parts.push((
            Span::styled(text, fg(ACCENT).add_modifier(Modifier::BOLD)),
            Some(Hit::Action(Action::Filter)),
        ));
    } else {
        parts.push((
            Span::styled("/ filter", fg(MUTED)),
            Some(Hit::Action(Action::Filter)),
        ));
    }
    let line = place(app, area, parts);
    frame.render_widget(Paragraph::new(line), area);
}

/// The columns that fit in `width`, in display order, with their widths.
fn fit(view: View, k8s: bool, width: u16) -> (Vec<usize>, Vec<Constraint>) {
    let all = app::columns(view, k8s);
    let min = |c: &Constraint| match *c {
        Constraint::Length(n) | Constraint::Min(n) => n,
        _ => 4,
    };
    let mut keep: Vec<usize> = (0..all.len()).collect();
    keep.sort_by_key(|&i| all[i].priority);
    // Borders, the highlight symbol and one space between columns.
    let need = |keep: &[usize]| keep.iter().map(|&i| min(&all[i].width) + 1).sum::<u16>() + 3;
    while keep.len() > 2 && need(&keep) > width {
        keep.pop();
    }
    keep.sort_unstable();
    let constraints = keep.iter().map(|&i| all[i].width).collect();
    (keep, constraints)
}

fn draw_table(frame: &mut Frame, area: Rect, app: &mut App) {
    let v = app.view.index();
    let sort = app.sort[v];
    let (columns, constraints) = fit(app.view, app.k8s, area.width);
    let names = app::columns(app.view, app.k8s);
    let header = TableRow::new(columns.iter().map(|&i| {
        let name = names[i].name;
        let label = if Some(i) == sort {
            format!("{name} {}", if app.reverse[v] { "▴" } else { "▾" })
        } else {
            name.to_owned()
        };
        Cell::from(label).style(fg(MUTED).add_modifier(Modifier::BOLD))
    }));
    // Click targets in the table's own layout: inside the border, after the
    // one-column highlight symbol, columns one space apart.
    let inner = area.inner(Margin::new(1, 1));
    let cells = Rect {
        x: inner.x + 1,
        width: inner.width.saturating_sub(1),
        ..inner
    };
    let spans = Layout::horizontal(constraints.clone())
        .flex(Flex::Start)
        .spacing(1)
        .split(cells);
    for (rect, &i) in spans.iter().zip(&columns) {
        app.hits.push((Rect { height: 1, ..*rect }, Hit::Column(i)));
    }
    app.page = usize::from(area.height.saturating_sub(3)).max(1);
    if app.rows.is_empty() {
        let message = match (app.view, app.filter.is_empty()) {
            (_, false) => "No row matches the filter. Press Esc to clear it.".to_owned(),
            (View::Destinations | View::Flows, true) => {
                "Waiting for traffic… Run the program you want to watch, or check the target."
                    .to_owned()
            }
            (View::Dns, true) => "No DNS lookups seen yet.".to_owned(),
            _ => "Nothing here yet.".to_owned(),
        };
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(fg(LINE));
        frame.render_widget(
            Paragraph::new(Line::styled(message, fg(MUTED))).block(block),
            area,
        );
        return;
    }
    // Keep the first visible row across frames, so the cursor moves inside
    // the page; build only the rows on it.
    let selected = app.selected[v];
    let offset = &mut app.offset[v];
    if selected < *offset {
        *offset = selected;
    } else if selected >= *offset + app.page {
        *offset = selected + 1 - app.page;
    }
    let offset = *offset;
    let shown = offset..app.rows.len().min(offset + app.page);
    for (line, index) in shown.clone().enumerate() {
        let y = inner.y + 1 + line as u16;
        app.hits
            .push((Rect::new(inner.x, y, inner.width, 1), Hit::Row(index)));
    }
    let rows: Vec<TableRow> = app.rows[shown]
        .iter()
        .map(|r| {
            TableRow::new(
                columns
                    .iter()
                    .filter_map(|&i| r.cells.get(i))
                    .map(|c| Cell::from(Span::styled(clean(&c.text), tone(c.tone)))),
            )
        })
        .collect();
    let selected_style = if no_color() {
        Style::default().add_modifier(Modifier::REVERSED)
    } else {
        Style::default()
            .bg(SELECTED_BG)
            .add_modifier(Modifier::BOLD)
    };
    let table = Table::new(rows, constraints)
        .header(header)
        .flex(Flex::Start)
        .column_spacing(1)
        .row_highlight_style(selected_style)
        .highlight_symbol(Span::styled("▍", fg(ACCENT)))
        .block(
            Block::bordered()
                .border_type(BorderType::Rounded)
                .border_style(fg(LINE)),
        );
    let mut state = TableState::default().with_selected(Some(selected - offset));
    frame.render_stateful_widget(table, area, &mut state);
    if app.rows.len() <= app.page {
        return;
    }
    let mut scroll = ScrollbarState::new(app.rows.len()).position(app.selected[v]);
    frame.render_stateful_widget(
        Scrollbar::new(ScrollbarOrientation::VerticalRight)
            .begin_symbol(None)
            .end_symbol(None)
            .track_symbol(Some("│"))
            .thumb_symbol("┃")
            .thumb_style(fg(MUTED))
            .track_style(fg(LINE)),
        area.inner(Margin::new(0, 1)),
        &mut scroll,
    );
}

fn kv(key: &str, value: impl Into<String>, value_style: Style) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{key:<11}"), fg(MUTED)),
        Span::styled(clean(&value.into()), value_style),
    ])
}

fn detail_lines(app: &App, store: &Store) -> (String, Vec<Line<'static>>) {
    let Some(row) = app.selected_row() else {
        return (String::new(), Vec::new());
    };
    let at = now();
    let plain = fg(TEXT);
    match &row.target {
        Target::Destination(d) => {
            let mut lines = vec![
                kv(
                    "result",
                    format!("{} ({})", d.verdict.as_str(), d.status.label()),
                    crate::ui::tone(crate::app::status_tone(d.status)),
                ),
                kv("port", format!("{}/{}", d.port, d.proto), fg(ACCENT)),
                kv("name from", d.via.as_str(), plain),
                kv(
                    "attempts",
                    d.statuses
                        .iter()
                        .map(|(s, n)| format!("{} {n}", s.label()))
                        .collect::<Vec<_>>()
                        .join(", "),
                    plain,
                ),
                kv(
                    "addresses",
                    d.ips
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(" "),
                    fg(MUTED),
                ),
            ];
            if !d.peers.is_empty() {
                lines.push(kv(
                    "peers",
                    d.peers
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(" "),
                    fg(MUTED),
                ));
            }
            lines.push(kv("processes", d.processes.join(", "), fg(INFO)));
            lines.push(kv("sources", d.sources.join(", "), fg(INFO)));
            lines.push(kv(
                "from",
                d.source_ips
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(" "),
                fg(MUTED),
            ));
            if !d.alpn.is_empty() {
                lines.push(kv("alpn", d.alpn.join(", "), plain));
            }
            lines.push(kv(
                "bytes",
                format!(
                    "↑ {}  ↓ {}",
                    human_bytes(d.tx_bytes),
                    human_bytes(d.rx_bytes)
                ),
                fg(MUTED),
            ));
            lines.push(kv(
                "seen",
                format!("{} → {}", rfc3339(d.first_seen), rfc3339(d.last_seen)),
                fg(MUTED),
            ));
            let hint = match d.status {
                scent_core::Status::NoReply => {
                    "Silently dropped: typical of a firewall. Request this host and port."
                }
                scent_core::Status::Refused => {
                    "Refused: nothing listens there, or a firewall answers with a reset."
                }
                scent_core::Status::Rejected => {
                    "Rejected by a firewall (ICMP administratively prohibited)."
                }
                scent_core::Status::Reset => {
                    "Cut after the client named the server: a proxy or TLS filter blocks this name."
                }
                scent_core::Status::Unreachable => "No route to this address.",
                scent_core::Status::Failed => {
                    "Failed (socket polling cannot tell a refusal from a timeout)."
                }
                _ => "",
            };
            if !hint.is_empty() {
                lines.push(Line::raw(""));
                lines.push(Line::styled(hint, fg(WARN)));
            }
            (format!("{}:{}", d.name, d.port), lines)
        }
        Target::Flow(source, id) => {
            let Some(r) = store.row(*source, *id) else {
                return (String::new(), Vec::new());
            };
            let f = &r.flow;
            let mut lines = vec![
                kv(
                    "status",
                    f.status.label(),
                    crate::ui::tone(crate::app::status_tone(f.status)),
                ),
                kv(
                    "direction",
                    format!(
                        "{}{}",
                        f.direction.as_str(),
                        if f.inferred {
                            " (guessed from ports)"
                        } else {
                            ""
                        }
                    ),
                    plain,
                ),
                kv("local", f.key.local.to_string(), fg(MUTED)),
                kv("remote", f.key.remote.to_string(), plain),
                kv("host", r.host.as_deref().unwrap_or("-").to_owned(), plain),
                kv("name from", r.via.as_str(), fg(MUTED)),
            ];
            if let Some(alpn) = &f.alpn {
                lines.push(kv("alpn", alpn.clone(), plain));
            }
            if f.retries > 0 {
                lines.push(kv("retries", f.retries.to_string(), fg(WARN)));
            }
            let process = r.pid.map(|pid| {
                let info = store.proc(r.source, pid);
                format!(
                    "{} (pid {pid}) {}",
                    info.map(|i| i.name.as_str()).unwrap_or("?"),
                    info.map(|i| i.cmd.as_str()).unwrap_or("")
                )
            });
            lines.push(kv(
                "process",
                process.unwrap_or_else(|| "unknown".into()),
                fg(INFO),
            ));
            lines.push(kv("source", store.source(r.source).label.clone(), fg(INFO)));
            if f.metered {
                lines.push(kv(
                    "sent",
                    format!("{} in {} packets", human_bytes(f.tx_bytes), f.tx_packets),
                    fg(MUTED),
                ));
                lines.push(kv(
                    "received",
                    format!("{} in {} packets", human_bytes(f.rx_bytes), f.rx_packets),
                    fg(MUTED),
                ));
            }
            lines.push(kv(
                "age",
                format!(
                    "{} (last {} ago)",
                    ago(f.first_seen, at),
                    ago(f.last_seen, at)
                ),
                fg(MUTED),
            ));
            (format!("{} → {}", f.key.local, f.key.remote), lines)
        }
        Target::Process { source, pid } => {
            let info = pid.and_then(|p| store.proc(*source, p));
            let lines = vec![
                kv(
                    "pid",
                    pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into()),
                    plain,
                ),
                kv(
                    "parent",
                    info.and_then(|i| i.ppid)
                        .map(|p| p.to_string())
                        .unwrap_or_default(),
                    fg(MUTED),
                ),
                kv(
                    "user",
                    info.and_then(|i| i.user.clone()).unwrap_or_default(),
                    fg(MUTED),
                ),
                kv(
                    "container",
                    info.and_then(|i| i.container.clone()).unwrap_or_default(),
                    fg(MUTED),
                ),
                kv(
                    "command",
                    info.map(|i| i.cmd.clone()).unwrap_or_default(),
                    plain,
                ),
            ];
            (
                info.map(|i| i.name.clone())
                    .unwrap_or_else(|| "process".into()),
                lines,
            )
        }
        Target::Pod(source) => {
            let s = store.source(*source);
            let mut lines = Vec::new();
            if let Some(pod) = &s.pod {
                lines.push(kv("namespace", pod.namespace.clone(), plain));
                lines.push(kv(
                    "workload",
                    pod.workload.clone().unwrap_or_default(),
                    plain,
                ));
                lines.push(kv("node", pod.node.clone().unwrap_or_default(), fg(MUTED)));
                lines.push(kv(
                    "pod ip",
                    pod.ip.map(|i| i.to_string()).unwrap_or_default(),
                    fg(MUTED),
                ));
                if pod.host_network {
                    lines.push(Line::styled(
                        "uses the host network: its traffic mixes with the node's",
                        fg(WARN),
                    ));
                }
            }
            if let Some(info) = &s.info {
                lines.push(kv(
                    "probe",
                    format!("{} on {}", info.backend, info.host),
                    fg(INFO),
                ));
            }
            lines.push(kv(
                "packets",
                format!("{} ({} dropped)", s.stats.packets, s.stats.drops),
                fg(MUTED),
            ));
            if let Some(reason) = &s.ended {
                lines.push(kv("ended", reason.clone(), fg(WARN)));
            }
            (s.label.clone(), lines)
        }
        Target::Dns(i) => {
            let Some(e) = store.dns().get(*i) else {
                return (String::new(), Vec::new());
            };
            let lines = vec![
                kv(
                    "result",
                    e.last.clone(),
                    if e.answered > 0 { fg(GOOD) } else { fg(BAD) },
                ),
                kv(
                    "queries",
                    format!(
                        "{} ({} answered, {} failed)",
                        e.queries, e.answered, e.failed
                    ),
                    plain,
                ),
                kv(
                    "addresses",
                    e.ips
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(" "),
                    fg(MUTED),
                ),
                kv("cnames", e.cnames.join(" → "), fg(MUTED)),
                kv(
                    "seen",
                    format!("{} → {}", rfc3339(e.first_seen), rfc3339(e.last_seen)),
                    fg(MUTED),
                ),
            ];
            (e.name.clone(), lines)
        }
        Target::Log => {
            let text = row.cells.last().map(|c| c.text.clone()).unwrap_or_default();
            ("log".into(), vec![Line::styled(clean(&text), plain)])
        }
    }
}

fn draw_details(frame: &mut Frame, area: Rect, app: &mut App, store: &Store) {
    let (title, lines) = detail_lines(app, store);
    app.hits.push((area, Hit::Details));
    app.detail_scroll = app.detail_scroll.min(lines.len().saturating_sub(1) as u16);
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(fg(LINE))
        .title(Span::styled(
            format!(" {} ", clean(&title)),
            fg(ACCENT).add_modifier(Modifier::BOLD),
        ));
    frame.render_widget(
        Paragraph::new(lines)
            .block(block)
            .wrap(Wrap { trim: false })
            .scroll((app.detail_scroll, 0)),
        area,
    );
}

fn draw_footer(frame: &mut Frame, area: Rect, app: &mut App) {
    if let Some((text, toast_tone, at)) = &app.toast
        && at.elapsed().as_secs() < 4
    {
        frame.render_widget(
            Paragraph::new(Line::styled(format!(" {}", clean(text)), tone(*toast_tone))),
            area,
        );
        return;
    }
    if app.mode == Mode::Filter {
        let line = Line::from(vec![
            Span::styled(" type to filter ", fg(MUTED)),
            Span::styled("Enter", fg(ACCENT).add_modifier(Modifier::BOLD)),
            Span::styled(" keep  ", fg(MUTED)),
            Span::styled("Esc", fg(ACCENT).add_modifier(Modifier::BOLD)),
            Span::styled(" clear", fg(MUTED)),
        ]);
        frame.render_widget(Paragraph::new(line), area);
        return;
    }
    // Help comes first so it survives a narrow terminal.
    let mut parts = vec![(Span::raw(" "), None)];
    let mut width = 1;
    let mut hints = keys::footer();
    hints.sort_by_key(|(action, ..)| *action != Action::Help);
    for (action, key, label) in hints {
        let w = key.chars().count() + label.chars().count() + 3;
        if width + w > usize::from(area.width) {
            break;
        }
        width += w;
        parts.push((
            Span::styled(key, fg(ACCENT).add_modifier(Modifier::BOLD)),
            Some(Hit::Action(action)),
        ));
        parts.push((
            Span::styled(format!(" {label}  "), fg(MUTED)),
            Some(Hit::Action(action)),
        ));
    }
    let line = place(app, area, parts);
    frame.render_widget(Paragraph::new(line), area);
}

fn draw_help(frame: &mut Frame, area: Rect) {
    let entry = |label: &str, text: &str| {
        Line::from(vec![
            Span::styled(
                format!("{label:<6}"),
                fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            Span::styled(text.to_owned(), fg(TEXT)),
        ])
    };
    let views = format!("1-{}", View::ALL.len());
    let mut entries: Vec<Line> = vec![
        entry(&views, "Jump to a view"),
        entry("Esc", "Clear the filter, or close details"),
    ];
    entries.extend(BINDINGS.iter().map(|b| entry(b.label, b.long)));
    let mouse = [
        "Mouse: click a tab, a row (again for details), a column (again to reverse),",
        "a chip or a button; the wheel scrolls. Shift-drag selects text.",
    ];
    // Two columns when they fit, so the card fits short terminals.
    let column = 48;
    let two = area.width >= 2 * column + 6;
    let per_column = if two {
        entries.len().div_ceil(2)
    } else {
        entries.len()
    };
    let width = if two {
        2 * column + 4
    } else {
        (column + 4).min(area.width.saturating_sub(2))
    };
    let height = (per_column as u16 + mouse.len() as u16 + 4).min(area.height.saturating_sub(2));
    let rect = Rect {
        x: area.x + (area.width - width) / 2,
        y: area.y + (area.height - height) / 2,
        width,
        height,
    };
    frame.render_widget(Clear, rect);
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(fg(ACCENT))
        .title(Span::styled(
            " Keys ",
            fg(ACCENT).add_modifier(Modifier::BOLD),
        ))
        .title_bottom(Span::styled(" any key or click closes ", fg(MUTED)));
    let inner = block.inner(rect);
    frame.render_widget(block, rect);
    let [list, foot] = Layout::vertical([
        Constraint::Min(1),
        Constraint::Length(mouse.len() as u16 + 1),
    ])
    .areas(inner);
    let halves: Vec<Rect> = if two {
        Layout::horizontal([Constraint::Length(column), Constraint::Min(1)])
            .split(list)
            .to_vec()
    } else {
        vec![list]
    };
    for (half, chunk) in halves.iter().zip(entries.chunks(per_column.max(1))) {
        frame.render_widget(Paragraph::new(chunk.to_vec()), *half);
    }
    let foot_lines: Vec<Line> = std::iter::once(Line::raw(""))
        .chain(mouse.iter().map(|m| Line::styled(*m, fg(MUTED))))
        .collect();
    frame.render_widget(Paragraph::new(foot_lines).wrap(Wrap { trim: true }), foot);
}
