//! TUI state: the views, their rows, and what the keys do.
//!
//! Rows are rebuilt from the store only when the store changed, at most a few
//! times per second, and only the visible rows are drawn.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::layout::{Constraint, Position, Rect};
use scent_core::event::{Direction, Endpoint, Proto, Ts, now};
use scent_core::report::human_bytes;
use scent_core::store::{Class, Destination, Filter, Store, Verdict, is_noise, is_private};

use crate::keys::{self, Action};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum View {
    Destinations,
    Flows,
    Processes,
    Dns,
    Log,
}

impl View {
    pub const ALL: [View; 5] = [
        View::Destinations,
        View::Flows,
        View::Processes,
        View::Dns,
        View::Log,
    ];

    pub fn index(self) -> usize {
        self as usize
    }

    pub fn title(self, k8s: bool) -> &'static str {
        match self {
            View::Destinations => "Destinations",
            View::Flows => "Flows",
            View::Processes if k8s => "Pods",
            View::Processes => "Processes",
            View::Dns => "DNS",
            View::Log => "Log",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DirMode {
    Both,
    Egress,
    Ingress,
}

impl DirMode {
    pub fn label(self) -> &'static str {
        match self {
            DirMode::Both => "both",
            DirMode::Egress => "egress",
            DirMode::Ingress => "ingress",
        }
    }

    fn direction(self) -> Option<Direction> {
        match self {
            DirMode::Both => None,
            DirMode::Egress => Some(Direction::Egress),
            DirMode::Ingress => Some(Direction::Ingress),
        }
    }
}

/// How a cell is colored.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tone {
    Plain,
    Muted,
    Good,
    Bad,
    Warn,
    Accent,
    Info,
}

#[derive(Clone, Debug)]
pub struct CellText {
    pub text: String,
    pub tone: Tone,
    /// Sort key for a column of numbers or times, ascending in the order a
    /// person wants first (so "most" and "latest" are negative); text sorts
    /// by itself.
    pub key: Option<i64>,
}

/// One column of a view: its header, width, and importance (lower stays
/// longer on a narrow terminal). Row builders put their cells in this order.
pub struct Column {
    pub name: &'static str,
    pub width: Constraint,
    pub priority: u8,
}

const fn col(name: &'static str, width: Constraint, priority: u8) -> Column {
    Column {
        name,
        width,
        priority,
    }
}

use Constraint::{Length, Min};

const DEST_COLUMNS: &[Column] = &[
    col("RESULT", Length(10), 1),
    col("DESTINATION", Min(24), 0),
    col("PORT", Length(9), 2),
    col("STATUS", Length(16), 3),
    col("ADDRESSES", Length(18), 5),
    col("TRIES", Length(5), 8),
    col("WHO", Length(16), 4),
    col("VIA", Length(5), 7),
    col("LAST", Length(5), 6),
];
const FLOW_COLUMNS: &[Column] = &[
    col("DIR", Length(6), 3),
    col("PROTO", Length(5), 9),
    col("LOCAL", Length(22), 8),
    col("REMOTE", Length(24), 0),
    col("HOST", Min(18), 1),
    col("STATUS", Length(11), 2),
    col("SENT", Length(9), 5),
    col("RECV", Length(9), 6),
    col("WHO", Length(14), 4),
    col("AGE", Length(5), 7),
];
const PROC_COLUMNS: &[Column] = &[
    col("PROCESS", Length(20), 0),
    col("PID", Length(8), 3),
    col("FLOWS", Length(6), 4),
    col("DESTS", Length(6), 2),
    col("BLOCKED", Length(8), 1),
    col("SENT", Length(9), 6),
    col("RECV", Length(9), 7),
    col("COMMAND", Min(20), 5),
];
const POD_COLUMNS: &[Column] = &[
    col("POD", Min(28), 0),
    col("NODE", Length(16), 5),
    col("FLOWS", Length(6), 4),
    col("DESTS", Length(6), 2),
    col("BLOCKED", Length(8), 1),
    col("SENT", Length(9), 6),
    col("RECV", Length(9), 7),
    col("PROBE", Length(10), 3),
];
const DNS_COLUMNS: &[Column] = &[
    col("NAME", Min(30), 0),
    col("RESULT", Length(12), 1),
    col("ANSWERS", Length(36), 2),
    col("QUERIES", Length(8), 4),
    col("LAST", Length(6), 3),
];
const LOG_COLUMNS: &[Column] = &[col("#", Length(2), 1), col("MESSAGE", Min(40), 0)];

pub fn columns(view: View, k8s: bool) -> &'static [Column] {
    match view {
        View::Destinations => DEST_COLUMNS,
        View::Flows => FLOW_COLUMNS,
        View::Processes if k8s => POD_COLUMNS,
        View::Processes => PROC_COLUMNS,
        View::Dns => DNS_COLUMNS,
        View::Log => LOG_COLUMNS,
    }
}

/// What a click lands on: the drawing records these each frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hit {
    Action(Action),
    Tab(usize),
    /// A column header (index into [`columns`]).
    Column(usize),
    /// A table row (index into `rows`).
    Row(usize),
    Details,
}

/// What the keys go to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Normal,
    /// Typing the text filter.
    Filter,
    Help,
}

fn matches_filter(row: &Row, needle: &str) -> bool {
    needle.is_empty()
        || row
            .cells
            .iter()
            .any(|c| c.text.to_ascii_lowercase().contains(needle))
}

/// The order of two cells of one column: by key when both have one, else by
/// text, case-insensitive.
fn cell_order(a: Option<&CellText>, b: Option<&CellText>) -> std::cmp::Ordering {
    match (a, b) {
        (Some(CellText { key: Some(x), .. }), Some(CellText { key: Some(y), .. })) => x.cmp(y),
        (Some(a), Some(b)) => a
            .text
            .chars()
            .flat_map(char::to_lowercase)
            .cmp(b.text.chars().flat_map(char::to_lowercase)),
        _ => std::cmp::Ordering::Equal,
    }
}

/// A cell that sorts by `key` (see [`CellText::key`]).
fn num(text: impl Into<String>, tone: Tone, key: i64) -> CellText {
    CellText {
        key: Some(key),
        ..cell(text, tone)
    }
}

fn cell(text: impl Into<String>, tone: Tone) -> CellText {
    CellText {
        text: text.into(),
        tone,
        key: None,
    }
}

/// What a row points at, for its details.
#[derive(Clone, Debug)]
pub enum Target {
    Destination(Box<Destination>),
    /// A flow, by source and id: row positions change when old rows merge.
    Flow(u16, u64),
    Process {
        source: u16,
        pid: Option<u32>,
    },
    Pod(u16),
    Dns(usize),
    Log,
}

#[derive(Clone, Debug)]
pub struct Row {
    pub key: String,
    pub cells: Vec<CellText>,
    pub target: Target,
}

#[derive(Default, Clone, Debug)]
pub struct Counts {
    pub destinations: usize,
    pub blocked: usize,
    pub partial: usize,
    pub allowed: usize,
    pub pending: usize,
    pub flows: usize,
    pub processes: usize,
    pub dns: usize,
    pub log: usize,
    pub tx: u64,
    pub rx: u64,
    pub drops: u64,
}

pub struct App {
    pub view: View,
    pub dir: DirMode,
    pub blocked_only: bool,
    pub external_only: bool,
    pub loopback: bool,
    pub filter: String,
    pub mode: Mode,
    /// The column each view is sorted by; `None` is the view's own order
    /// (destinations: blocked first).
    pub sort: [Option<usize>; View::ALL.len()],
    pub reverse: [bool; View::ALL.len()],
    pub selected: [usize; View::ALL.len()],
    /// The first row on screen, per view.
    pub offset: [usize; View::ALL.len()],
    selected_key: [Option<String>; View::ALL.len()],
    pub details: bool,
    /// The first line of the details pane on screen.
    pub detail_scroll: u16,
    pub paused: bool,
    pub toast: Option<(String, Tone, Instant)>,
    pub rows: Vec<Row>,
    /// Where the last frame put each clickable thing; later entries are on top.
    pub hits: Vec<(Rect, Hit)>,
    pub counts: Counts,
    pub target: String,
    pub status: String,
    pub started: Instant,
    pub duration: Option<Duration>,
    pub k8s: bool,
    pub replay: bool,
    pub quit: bool,
    pub export: bool,
    pub page: usize,
    computed: Option<(u64, Instant)>,
    force: bool,
    rate: (u64, u64, Instant, f64, f64),
    last_click: Option<(Hit, Instant)>,
}

pub fn ago(ts: Ts, at: Ts) -> String {
    let secs = at.saturating_sub(ts) / 1_000_000;
    match secs {
        0..60 => format!("{secs}s"),
        60..3600 => format!("{}m", secs / 60),
        _ => format!("{}h", secs / 3600),
    }
}

pub fn verdict_cell(v: Verdict) -> CellText {
    match v {
        Verdict::Blocked => cell("✘ blocked", Tone::Bad),
        Verdict::Partial => cell("◐ partial", Tone::Warn),
        Verdict::Allowed => cell("✔ allowed", Tone::Good),
        Verdict::Unknown => cell("? unknown", Tone::Warn),
        Verdict::Pending => cell("… pending", Tone::Muted),
    }
}

pub fn status_tone(status: scent_core::Status) -> Tone {
    if status.blocked() {
        Tone::Bad
    } else if status.allowed() {
        Tone::Good
    } else {
        Tone::Muted
    }
}

fn list<T: ToString>(items: &[T], max: usize) -> String {
    let mut text = items
        .iter()
        .take(max)
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(" ");
    if items.len() > max {
        text.push_str(&format!(" +{}", items.len() - max));
    }
    text
}

fn endpoint(e: &Endpoint) -> String {
    e.to_string()
}

impl App {
    pub fn new(
        target: String,
        duration: Option<Duration>,
        k8s: bool,
        replay: bool,
        filter: &Filter,
    ) -> Self {
        Self {
            view: View::Destinations,
            dir: match filter.direction {
                None => DirMode::Both,
                Some(Direction::Egress) => DirMode::Egress,
                Some(Direction::Ingress) => DirMode::Ingress,
            },
            blocked_only: filter.only_blocked,
            external_only: filter.external_only,
            loopback: filter.loopback,
            filter: String::new(),
            mode: Mode::Normal,
            sort: [None; View::ALL.len()],
            reverse: [false; View::ALL.len()],
            selected: [0; View::ALL.len()],
            offset: [0; View::ALL.len()],
            selected_key: Default::default(),
            details: true,
            detail_scroll: 0,
            paused: false,
            toast: None,
            rows: Vec::new(),
            hits: Vec::new(),
            counts: Counts::default(),
            target,
            status: String::new(),
            started: Instant::now(),
            duration,
            k8s,
            replay,
            quit: false,
            export: false,
            page: 10,
            computed: None,
            force: true,
            rate: (0, 0, Instant::now(), 0.0, 0.0),
            last_click: None,
        }
    }

    pub fn store_filter(&self) -> Filter {
        Filter {
            direction: self.dir.direction(),
            external_only: self.external_only,
            only_blocked: self.blocked_only,
            loopback: self.loopback,
        }
    }

    pub fn rates(&self) -> (f64, f64) {
        (self.rate.3, self.rate.4)
    }

    pub fn toast(&mut self, text: impl Into<String>, tone: Tone) {
        self.toast = Some((text.into(), tone, Instant::now()));
    }

    /// Rebuild the rows if the store changed (or a setting did), and at
    /// least every second, so ages and rates move when traffic stops.
    pub fn refresh(&mut self, store: &Store) {
        let stale = match self.computed {
            None => true,
            Some((version, at)) => {
                (version != store.version && at.elapsed() >= Duration::from_millis(250))
                    || at.elapsed() >= Duration::from_secs(1)
            }
        };
        if !(self.force || (stale && !self.paused)) {
            return;
        }
        self.force = false;
        self.computed = Some((store.version, Instant::now()));
        self.compute(store);
    }

    fn compute(&mut self, store: &Store) {
        let at = now();
        let needle = self.filter.to_ascii_lowercase();
        let filter = self.store_filter();
        let grouped = store.destinations(&filter);
        let mut counts = Counts {
            destinations: grouped.attributed.len() + grouped.unattributed.len(),
            dns: store.dns().len(),
            log: store.warnings.len()
                + store.sources.iter().filter(|s| s.info.is_some()).count()
                + store.sources.iter().filter(|s| s.finished).count(),
            drops: store.sources.iter().map(|s| s.stats.drops).sum(),
            ..Counts::default()
        };
        for d in grouped.attributed.iter().chain(&grouped.unattributed) {
            match d.verdict {
                Verdict::Blocked => counts.blocked += 1,
                Verdict::Partial => counts.partial += 1,
                Verdict::Allowed => counts.allowed += 1,
                Verdict::Pending | Verdict::Unknown => counts.pending += 1,
            }
        }
        let visible: Vec<usize> = store
            .rows()
            .iter()
            .enumerate()
            .filter(|(_, r)| filter.keeps(r) && store.class(r) != Class::OutOfScope)
            .map(|(i, _)| i)
            .collect();
        counts.flows = visible.len();
        for &i in &visible {
            let f = &store.rows()[i].flow;
            counts.tx += f.tx_bytes;
            counts.rx += f.rx_bytes;
        }
        // Rates from every flow, so toggling a filter shows no false spike.
        let (tx0, rx0, t0, _, _) = self.rate;
        let dt = t0.elapsed().as_secs_f64();
        if dt >= 0.5 {
            let (tx, rx) = store.rows().iter().fold((0, 0), |(tx, rx), r| {
                (tx + r.flow.tx_bytes, rx + r.flow.rx_bytes)
            });
            let first = tx0 == 0 && rx0 == 0;
            let rate = |now: u64, then: u64| {
                if first {
                    0.0
                } else {
                    now.saturating_sub(then) as f64 / dt
                }
            };
            self.rate = (tx, rx, Instant::now(), rate(tx, tx0), rate(rx, rx0));
        }
        // Only the Processes view needs its rows; the tab needs the count.
        let processes = if self.view == View::Processes {
            let rows = self.process_rows(store, &visible);
            counts.processes = rows.len();
            rows
        } else {
            counts.processes = self.process_keys(store, &visible).len();
            Vec::new()
        };
        let rows = match self.view {
            // The store already orders destinations: blocked first.
            View::Destinations => grouped
                .attributed
                .into_iter()
                .map(|d| dest_row(d, true, at))
                .chain(
                    grouped
                        .unattributed
                        .into_iter()
                        .map(|d| dest_row(d, false, at)),
                )
                .collect(),
            View::Flows => {
                // The newest 5000; a column sort orders those.
                let mut idx = visible;
                let rs = store.rows();
                idx.sort_by_key(|&i| std::cmp::Reverse(rs[i].flow.last_seen));
                // The text filter applies before the cut, so an older flow
                // can still be found.
                idx.into_iter()
                    .map(|i| flow_row(store, i, at))
                    .filter(|r| matches_filter(r, &needle))
                    .take(5000)
                    .collect()
            }
            View::Processes => processes,
            View::Dns => {
                let entries = store.dns();
                let mut idx: Vec<usize> = (0..entries.len()).collect();
                idx.sort_by_key(|&i| std::cmp::Reverse(entries[i].last_seen));
                idx.into_iter()
                    .map(|i| {
                        let e = &entries[i];
                        let tone = if e.answered > 0 {
                            Tone::Good
                        } else {
                            Tone::Bad
                        };
                        let mut answers = list(&e.ips, 3);
                        if answers.is_empty() && !e.cnames.is_empty() {
                            answers = format!("→ {}", e.cnames[0]);
                        }
                        Row {
                            key: e.name.clone(),
                            cells: vec![
                                cell(e.name.clone(), Tone::Plain),
                                num(e.last.clone(), tone, i64::from(e.answered > 0)),
                                cell(answers, Tone::Muted),
                                num(e.queries.to_string(), Tone::Plain, -i64::from(e.queries)),
                                num(ago(e.last_seen, at), Tone::Muted, -(e.last_seen as i64)),
                            ],
                            target: Target::Dns(i),
                        }
                    })
                    .collect()
            }
            View::Log => {
                let mut rows: Vec<Row> = Vec::new();
                for s in &store.sources {
                    if let Some(info) = &s.info {
                        rows.push(Row {
                            key: format!("src{}", s.id),
                            cells: vec![
                                cell("·", Tone::Muted),
                                cell(
                                    format!(
                                        "{}: capturing with {}{} on {} ({})",
                                        s.label,
                                        info.backend,
                                        if info.privileged { "" } else { " without root" },
                                        info.host,
                                        info.os
                                    ),
                                    Tone::Info,
                                ),
                            ],
                            target: Target::Log,
                        });
                    }
                    if s.finished {
                        rows.push(Row {
                            key: format!("end{}", s.id),
                            cells: vec![
                                cell("■", Tone::Warn),
                                cell(
                                    format!(
                                        "{}: ended{}",
                                        s.label,
                                        s.ended
                                            .as_ref()
                                            .map(|r| format!(" ({r})"))
                                            .unwrap_or_default()
                                    ),
                                    Tone::Warn,
                                ),
                            ],
                            target: Target::Log,
                        });
                    }
                }
                for (i, w) in store.warnings.iter().enumerate() {
                    rows.push(Row {
                        key: format!("w{i}"),
                        cells: vec![cell("!", Tone::Bad), cell(w.clone(), Tone::Plain)],
                        target: Target::Log,
                    });
                }
                rows
            }
        };
        let mut rows = rows;
        // Flows are filtered before their cut; the others before the sort.
        if self.view != View::Flows {
            rows.retain(|r| matches_filter(r, &needle));
        }
        if let Some(col) = self.sort[self.view.index()] {
            rows.sort_by(|a, b| cell_order(a.cells.get(col), b.cells.get(col)));
        }
        if self.reverse[self.view.index()] {
            rows.reverse();
        }
        self.counts = counts;
        self.rows = rows;
        // Keep the selection on the same row when rows move.
        let v = self.view.index();
        if let Some(key) = &self.selected_key[v]
            && let Some(i) = self.rows.iter().position(|r| &r.key == key)
        {
            self.selected[v] = i;
        }
        self.selected[v] = self.selected[v].min(self.rows.len().saturating_sub(1));
        self.selected_key[v] = self.rows.get(self.selected[v]).map(|r| r.key.clone());
    }

    /// A process of the Processes view: one per pod in Kubernetes, else one
    /// per source and pid.
    fn process_key(&self, row: &scent_core::store::Row) -> (u16, Option<u32>) {
        if self.k8s {
            (row.source, None)
        } else {
            (row.source, row.pid)
        }
    }

    /// The processes the Processes view lists (every pod, in Kubernetes).
    fn process_keys(&self, store: &Store, visible: &[usize]) -> HashSet<(u16, Option<u32>)> {
        let mut keys: HashSet<_> = visible
            .iter()
            .map(|&i| self.process_key(&store.rows()[i]))
            .collect();
        if self.k8s {
            keys.extend(store.sources.iter().map(|s| (s.id, None)));
        }
        keys
    }

    fn process_rows(&self, store: &Store, visible: &[usize]) -> Vec<Row> {
        #[derive(Default)]
        struct Agg {
            flows: usize,
            dests: HashSet<(IpAddr, u16, Proto)>,
            blocked: usize,
            tx: u64,
            rx: u64,
            last: Ts,
        }
        let mut groups: HashMap<(u16, Option<u32>), Agg> = HashMap::new();
        for &i in visible {
            let row = &store.rows()[i];
            let agg = groups.entry(self.process_key(row)).or_default();
            agg.flows += 1;
            // A server's clients are one service, not one destination each.
            let server = row.flow.server();
            agg.dests
                .insert((server.ip, server.port, row.flow.key.proto));
            agg.blocked += usize::from(row.flow.status.blocked());
            agg.tx += row.flow.tx_bytes;
            agg.rx += row.flow.rx_bytes;
            agg.last = agg.last.max(row.flow.last_seen);
        }
        if self.k8s {
            for s in &store.sources {
                groups.entry((s.id, None)).or_default();
            }
        }
        let mut list: Vec<((u16, Option<u32>), Agg)> = groups.into_iter().collect();
        // The key breaks ties: the map's order changes on every rebuild.
        list.sort_by(|(ka, a), (kb, b)| {
            b.blocked
                .cmp(&a.blocked)
                .then(b.last.cmp(&a.last))
                .then(ka.cmp(kb))
        });
        list.into_iter()
            .map(|((source, pid), agg)| {
                let blocked = num(
                    agg.blocked.to_string(),
                    if agg.blocked > 0 {
                        Tone::Bad
                    } else {
                        Tone::Muted
                    },
                    -(agg.blocked as i64),
                );
                let flows = num(agg.flows.to_string(), Tone::Plain, -(agg.flows as i64));
                let dests = num(
                    agg.dests.len().to_string(),
                    Tone::Plain,
                    -(agg.dests.len() as i64),
                );
                let tx = num(human_bytes(agg.tx), Tone::Muted, -(agg.tx as i64));
                let rx = num(human_bytes(agg.rx), Tone::Muted, -(agg.rx as i64));
                if self.k8s {
                    let s = store.source(source);
                    let node = s
                        .pod
                        .as_ref()
                        .and_then(|p| p.node.clone())
                        .unwrap_or_default();
                    let probe = match (&s.info, s.finished) {
                        (_, true) => cell("ended", Tone::Warn),
                        (Some(info), false) => cell(info.backend.clone(), Tone::Good),
                        (None, false) => cell("starting", Tone::Muted),
                    };
                    Row {
                        key: format!("pod{source}"),
                        cells: vec![
                            cell(s.label.clone(), Tone::Plain),
                            cell(node, Tone::Muted),
                            flows,
                            dests,
                            blocked,
                            tx,
                            rx,
                            probe,
                        ],
                        target: Target::Pod(source),
                    }
                } else {
                    let info = pid.and_then(|pid| store.proc(source, pid));
                    let name = match (info, pid) {
                        (Some(info), _) => info.name.clone(),
                        (None, Some(pid)) => format!("pid {pid}"),
                        (None, None) => "(unattributed)".into(),
                    };
                    Row {
                        key: format!("p{source}:{pid:?}"),
                        cells: vec![
                            cell(
                                name,
                                if pid.is_some() {
                                    Tone::Plain
                                } else {
                                    Tone::Muted
                                },
                            ),
                            num(
                                pid.map(|p| p.to_string()).unwrap_or_default(),
                                Tone::Muted,
                                pid.map_or(i64::MAX, i64::from),
                            ),
                            flows,
                            dests,
                            blocked,
                            tx,
                            rx,
                            cell(info.map(|i| i.cmd.clone()).unwrap_or_default(), Tone::Muted),
                        ],
                        target: Target::Process { source, pid },
                    }
                }
            })
            .collect()
    }

    fn select(&mut self, index: usize) {
        let v = self.view.index();
        let index = index.min(self.rows.len().saturating_sub(1));
        if index != self.selected[v] {
            self.detail_scroll = 0;
        }
        self.selected[v] = index;
        self.selected_key[v] = self.rows.get(self.selected[v]).map(|r| r.key.clone());
    }

    pub fn selected_row(&self) -> Option<&Row> {
        self.rows.get(self.selected[self.view.index()])
    }

    fn set_view(&mut self, view: View) {
        self.view = view;
        self.force = true;
    }

    pub fn key(&mut self, key: KeyEvent) {
        match self.mode {
            Mode::Filter => {
                match key.code {
                    KeyCode::Esc => {
                        self.mode = Mode::Normal;
                        self.filter.clear();
                    }
                    KeyCode::Enter => self.mode = Mode::Normal,
                    KeyCode::Backspace => {
                        self.filter.pop();
                    }
                    KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                        self.filter.push(c)
                    }
                    _ => {}
                }
                self.force = true;
            }
            // Any key closes the help.
            Mode::Help => self.mode = Mode::Normal,
            Mode::Normal if key.code == KeyCode::Esc => {
                if !self.filter.is_empty() {
                    self.filter.clear();
                    self.force = true;
                } else {
                    self.details = false;
                }
            }
            Mode::Normal => {
                if let Some(action) = keys::lookup(key.code, key.modifiers) {
                    self.act(action);
                }
            }
        }
    }

    /// What a key, a click on a button or a footer hint does.
    pub fn act(&mut self, action: Action) {
        let v = self.view.index();
        match action {
            Action::Quit => self.quit = true,
            Action::Help => self.mode = Mode::Help,
            Action::NextView => self.set_view(View::ALL[(v + 1) % View::ALL.len()]),
            Action::PrevView => {
                self.set_view(View::ALL[(v + View::ALL.len() - 1) % View::ALL.len()])
            }
            Action::View(i) => self.set_view(View::ALL[i.min(View::ALL.len() - 1)]),
            Action::Up => self.select(self.selected[v].saturating_sub(1)),
            Action::Down => self.select(self.selected[v] + 1),
            Action::PageUp => self.select(self.selected[v].saturating_sub(self.page)),
            Action::PageDown => self.select(self.selected[v] + self.page),
            Action::Top => self.select(0),
            Action::Bottom => self.select(usize::MAX),
            Action::Filter => self.mode = Mode::Filter,
            Action::Sort => {
                // The view's own order, then each column in turn.
                let count = columns(self.view, self.k8s).len();
                let next = match self.sort[v] {
                    None => Some(0),
                    Some(c) if c + 1 < count => Some(c + 1),
                    Some(_) => None,
                };
                self.sort_by(next);
            }
            Action::Reverse => {
                self.reverse[v] = !self.reverse[v];
                self.force = true;
            }
            Action::Blocked => {
                self.blocked_only = !self.blocked_only;
                self.force = true;
            }
            Action::Direction => {
                self.dir = match self.dir {
                    DirMode::Both => DirMode::Egress,
                    DirMode::Egress => DirMode::Ingress,
                    DirMode::Ingress => DirMode::Both,
                };
                self.force = true;
            }
            Action::External => {
                self.external_only = !self.external_only;
                self.force = true;
            }
            Action::Details => {
                self.details = !self.details;
                self.detail_scroll = 0;
            }
            Action::Pause => {
                self.paused = !self.paused;
                self.force = !self.paused;
            }
            Action::Export => self.export = true,
        }
    }

    fn sort_by(&mut self, column: Option<usize>) {
        let v = self.view.index();
        self.sort[v] = column;
        self.force = true;
        let name = column.map_or("the view's order (blocked first)", |c| {
            columns(self.view, self.k8s)[c].name
        });
        self.toast(format!("sorted by {name}"), Tone::Good);
    }

    /// A click or a wheel turn; true when the screen must be drawn again.
    pub fn mouse(&mut self, event: MouseEvent) -> bool {
        let at = Position::new(event.column, event.row);
        let hit = self
            .hits
            .iter()
            .rev()
            .find(|(r, _)| r.contains(at))
            .map(|&(_, h)| h);
        match event.kind {
            MouseEventKind::ScrollDown | MouseEventKind::ScrollUp => {
                let down = event.kind == MouseEventKind::ScrollDown;
                match hit {
                    Some(Hit::Details) => {
                        self.detail_scroll = if down {
                            self.detail_scroll.saturating_add(3)
                        } else {
                            self.detail_scroll.saturating_sub(3)
                        };
                    }
                    _ if self.mode == Mode::Normal => {
                        let v = self.view.index();
                        self.select(if down {
                            self.selected[v] + 3
                        } else {
                            self.selected[v].saturating_sub(3)
                        });
                    }
                    _ => return false,
                }
                true
            }
            MouseEventKind::Down(MouseButton::Left) => {
                // A click anywhere closes the help, like a key.
                if self.mode == Mode::Help {
                    self.mode = Mode::Normal;
                    return true;
                }
                let Some(hit) = hit else { return false };
                let double = self
                    .last_click
                    .is_some_and(|(h, t)| h == hit && t.elapsed() < Duration::from_millis(400));
                self.last_click = Some((hit, Instant::now()));
                match hit {
                    Hit::Action(Action::Filter) if self.mode == Mode::Filter => {
                        self.mode = Mode::Normal;
                    }
                    Hit::Action(action) => self.act(action),
                    Hit::Tab(i) => self.set_view(View::ALL[i]),
                    Hit::Column(c) => {
                        let v = self.view.index();
                        if self.sort[v] == Some(c) {
                            self.reverse[v] = !self.reverse[v];
                            self.force = true;
                        } else {
                            self.reverse[v] = false;
                            self.sort_by(Some(c));
                        }
                    }
                    Hit::Row(i) => {
                        let v = self.view.index();
                        // A second click on the selected row opens or closes
                        // its details, as does a double click.
                        if self.selected[v] == i || double {
                            self.act(Action::Details);
                        } else {
                            self.select(i);
                            self.detail_scroll = 0;
                        }
                    }
                    Hit::Details => return false,
                }
                true
            }
            _ => false,
        }
    }
}

fn dest_row(d: Destination, attributed: bool, at: Ts) -> Row {
    let who = if d.processes.is_empty() {
        list(&d.sources, 2)
    } else {
        list(&d.processes, 2)
    };
    let status = d
        .statuses
        .iter()
        .map(|(s, n)| {
            if *n == 1 {
                s.label().to_owned()
            } else {
                format!("{} ×{n}", s.label())
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    let (name, port) = match d.direction {
        Direction::Egress => (d.name.clone(), format!("{}/{}", d.port, d.proto)),
        Direction::Ingress => (
            format!("← inbound from {}", list(&d.peers, 2)),
            format!("{}/{}", d.port, d.proto),
        ),
    };
    let name = if attributed {
        name
    } else {
        format!("{name} ?")
    };
    let name_tone = if d.private { Tone::Muted } else { Tone::Plain };
    Row {
        key: format!("{:?}{}:{}{}", d.direction, d.name, d.port, d.proto),
        cells: vec![
            CellText {
                key: Some(d.verdict as i64),
                ..verdict_cell(d.verdict)
            },
            cell(name, name_tone),
            num(port, Tone::Accent, i64::from(d.port)),
            cell(status, status_tone(d.status)),
            cell(list(&d.ips, 2), Tone::Muted),
            num(d.attempts.to_string(), Tone::Plain, -i64::from(d.attempts)),
            cell(who, Tone::Info),
            cell(d.via.as_str(), Tone::Muted),
            num(ago(d.last_seen, at), Tone::Muted, -(d.last_seen as i64)),
        ],
        target: Target::Destination(Box::new(d)),
    }
}

fn flow_row(store: &Store, i: usize, at: Ts) -> Row {
    let row = &store.rows()[i];
    let f = &row.flow;
    let (dir, tone) = match f.direction {
        Direction::Egress => ("→ out", Tone::Accent),
        Direction::Ingress => ("← in", Tone::Info),
    };
    let dir = if f.inferred {
        format!("{dir}?")
    } else {
        dir.to_owned()
    };
    let who = store
        .process_name(row)
        .map(Cow::into_owned)
        .unwrap_or_else(|| {
            if store.sources.len() > 1 {
                store.source(row.source).label.clone()
            } else {
                String::new()
            }
        });
    let bytes = |n: u64| {
        if f.metered {
            human_bytes(n)
        } else {
            "—".into()
        }
    };
    let remote_tone = if is_private(&f.key.remote.ip) || is_noise(&f.key.remote.ip) {
        Tone::Muted
    } else {
        Tone::Plain
    };
    Row {
        key: format!("{}:{}", row.source, f.id),
        cells: vec![
            cell(dir, tone),
            cell(f.key.proto.as_str(), Tone::Muted),
            cell(endpoint(&f.key.local), Tone::Muted),
            cell(endpoint(&f.key.remote), remote_tone),
            cell(row.host.as_deref().unwrap_or(""), Tone::Plain),
            num(
                match row.attempts {
                    1 => f.status.label().to_owned(),
                    n => format!("{} ×{n}", f.status.label()),
                },
                status_tone(f.status),
                i64::from(!f.status.blocked()),
            ),
            num(bytes(f.tx_bytes), Tone::Muted, -(f.tx_bytes as i64)),
            num(bytes(f.rx_bytes), Tone::Muted, -(f.rx_bytes as i64)),
            cell(who, Tone::Info),
            num(ago(f.first_seen, at), Tone::Muted, -(f.first_seen as i64)),
        ],
        target: Target::Flow(row.source, f.id),
    }
}
