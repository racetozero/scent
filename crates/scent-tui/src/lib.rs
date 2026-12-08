//! The scent terminal UI: live destinations (the allowlist), flows,
//! processes or pods, DNS lookups and a log, in one screen that works with
//! the keyboard and the mouse.
//!
//! The UI owns no capture. It reads a [`Feed`]: a store plus the channel of
//! event batches that fills it, so a live capture, a Kubernetes session and a
//! recording look the same.

mod app;
mod keys;
#[cfg(test)]
mod regressions;
mod ui;

use std::io;
use std::time::Duration;

use crossterm::event::{
    DisableMouseCapture, EnableMouseCapture, Event as TermEvent, EventStream, KeyCode,
    KeyEventKind, KeyModifiers,
};
use futures_util::StreamExt;
use scent_core::event::Event;
use scent_core::report::{self, Format, Report};
use scent_core::store::{Filter, SourceId, Store};
use tokio::sync::{mpsc, watch};

use app::{App, Tone};

/// Where the UI gets its data.
pub trait Feed {
    fn store(&self) -> &Store;
    fn receiver(&mut self) -> &mut mpsc::Receiver<(SourceId, Vec<Event>)>;
    fn apply(&mut self, batch: (SourceId, Vec<Event>));
    fn report(&self, filter: Filter) -> Report;
}

pub struct Config {
    pub target: String,
    /// Quit by itself after this long.
    pub duration: Option<Duration>,
    pub filter: Filter,
    /// Show pods instead of processes.
    pub k8s: bool,
    /// The data is a recording: nothing new arrives.
    pub replay: bool,
    /// A line of status from the caller ("command exited with 0", "3 pods").
    pub status: Option<watch::Receiver<String>>,
}

/// Mouse reporting on, for as long as it lives: it is turned off on return,
/// on an early error and on a panic, or the shell would get mouse codes.
struct Mouse;

impl Mouse {
    fn on() -> io::Result<Self> {
        static HOOK: std::sync::Once = std::sync::Once::new();
        HOOK.call_once(|| {
            let previous = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                let _ = crossterm::execute!(io::stdout(), DisableMouseCapture);
                previous(info);
            }));
        });
        crossterm::execute!(io::stdout(), EnableMouseCapture)?;
        Ok(Self)
    }
}

impl Drop for Mouse {
    fn drop(&mut self) {
        let _ = crossterm::execute!(io::stdout(), DisableMouseCapture);
    }
}

/// Run the UI until the user quits (or the duration passes).
/// Run the UI until the person quits, the duration ends, or `quit` resolves
/// (the caller's signals: `kill` or a closed terminal leave the screen
/// cleanly, like `q`).
pub async fn run<F: Feed>(
    feed: &mut F,
    config: Config,
    quit: impl Future<Output = ()>,
) -> io::Result<()> {
    let mut terminal = ratatui::try_init()?;
    let result = match Mouse::on() {
        Ok(mouse) => {
            let result = event_loop(&mut terminal, feed, config, quit).await;
            drop(mouse);
            result
        }
        Err(error) => Err(error),
    };
    ratatui::restore();
    result
}

/// Write the report as Markdown, CSV and JSON in the current folder.
fn export(feed: &impl Feed, app: &App) -> Result<String, String> {
    let dir = std::path::Path::new(".");
    let report = feed.report(app.store_filter());
    let stamp = report::rfc3339(scent_core::event::now()).replace([':', '-'], "");
    let base = dir.join(format!("scent-{}", stamp.trim_end_matches('Z')));
    let mut written = Vec::new();
    for (ext, format) in [
        ("md", Format::Markdown),
        ("csv", Format::Csv),
        ("json", Format::Json),
    ] {
        let path = base.with_extension(ext);
        std::fs::write(&path, report::render(&report, format))
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        written.push(path.display().to_string());
    }
    Ok(format!("wrote {}", written.join(", ")))
}

async fn event_loop<F: Feed>(
    terminal: &mut ratatui::DefaultTerminal,
    feed: &mut F,
    mut config: Config,
    quit: impl Future<Output = ()>,
) -> io::Result<()> {
    let mut app = App::new(
        config.target.clone(),
        config.duration,
        config.k8s,
        config.replay,
        &config.filter,
    );
    app.status = config
        .status
        .as_ref()
        .map(|s| s.borrow().clone())
        .unwrap_or_default();
    tokio::pin!(quit);
    let mut events = EventStream::new();
    let mut ticker = tokio::time::interval(Duration::from_millis(150));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let deadline = config.duration.map(|d| tokio::time::Instant::now() + d);
    let mut open = !config.replay;
    let mut status_open = config.status.is_some();
    let mut redraw = true;
    loop {
        if redraw {
            app.refresh(feed.store());
            terminal.draw(|frame| ui::draw(frame, &mut app, feed.store()))?;
            redraw = false;
        }
        if app.quit {
            return Ok(());
        }
        if app.export {
            app.export = false;
            match export(feed, &app) {
                Ok(message) => app.toast(message, Tone::Good),
                Err(message) => app.toast(message, Tone::Bad),
            }
            redraw = true;
            continue;
        }
        if deadline.is_some_and(|d| tokio::time::Instant::now() >= d) {
            return Ok(());
        }
        tokio::select! {
            () = &mut quit => return Ok(()),
            _ = ticker.tick() => redraw = true,
            batch = feed.receiver().recv(), if open => match batch {
                Some(batch) => {
                    feed.apply(batch);
                    while let Ok(batch) = feed.receiver().try_recv() {
                        feed.apply(batch);
                    }
                }
                None => open = false,
            },
            changed = async { config.status.as_mut().expect("guarded").changed().await }, if status_open => {
                match changed {
                    Ok(()) => app.status = config.status.as_ref().map(|s| s.borrow().clone()).unwrap_or_default(),
                    Err(_) => status_open = false,
                }
                redraw = true;
            }
            event = events.next() => {
                match event {
                    Some(Ok(TermEvent::Key(key))) if key.kind == KeyEventKind::Press => {
                        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
                            return Ok(());
                        }
                        app.key(key);
                        redraw = true;
                    }
                    // Moves and drags change nothing: no redraw for them.
                    Some(Ok(TermEvent::Mouse(mouse))) => redraw |= app.mouse(mouse),
                    Some(Ok(TermEvent::Resize(..))) => redraw = true,
                    Some(Ok(_)) => {}
                    Some(Err(error)) => return Err(error),
                    None => return Ok(()),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::View;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use scent_core::event::{Direction, Endpoint, Flow, FlowKey, ProcInfo, Proto, SECOND, Status};
    use scent_core::store::Scope;

    fn fixture() -> Store {
        let mut store = Store::new(scent_core::event::now() - 10 * SECOND);
        let s = store.add_source("laptop", None, Scope::All);
        store.apply(
            s,
            Event::Proc(ProcInfo {
                pid: 42,
                ppid: Some(1),
                name: "curl".into(),
                cmd: "curl -s".into(),
                ..ProcInfo::default()
            }),
        );
        let me: std::net::IpAddr = "10.0.0.2".parse().unwrap();
        for (id, remote, port, status, sni) in [
            (
                1,
                "140.82.112.3",
                443,
                Status::NoReply,
                Some("api.github.com"),
            ),
            (
                2,
                "93.184.216.34",
                443,
                Status::Open,
                Some("allowed.example.com"),
            ),
            (3, "203.0.113.9", 8443, Status::Refused, None),
        ] {
            let mut f = Flow::new(
                id,
                FlowKey {
                    proto: Proto::Tcp,
                    local: Endpoint::new(me, 40000 + id as u16),
                    remote: Endpoint::new(remote.parse().unwrap(), port),
                },
                Direction::Egress,
                store.started,
            );
            f.status = status;
            f.sni = sni.map(str::to_owned);
            f.pid = Some(42);
            f.metered = true;
            f.tx_bytes = 1200;
            store.apply(s, Event::Flow(f));
        }
        store
    }

    fn render(app: &mut App, store: &Store, width: u16, height: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        app.refresh(store);
        terminal.draw(|frame| ui::draw(frame, app, store)).unwrap();
        let buffer = terminal.backend().buffer().clone();
        let mut text = String::new();
        for y in 0..buffer.area.height {
            for x in 0..buffer.area.width {
                text.push_str(buffer[(x, y)].symbol());
            }
            text.push('\n');
        }
        text
    }

    #[test]
    fn destinations_show_blocked_first_with_names_and_processes() {
        let store = fixture();
        let mut app = App::new(
            "all processes".into(),
            None,
            false,
            false,
            &Filter::default(),
        );
        let screen = render(&mut app, &store, 200, 30);
        assert!(screen.contains("1 Destinations 3"), "{screen}");
        assert!(screen.contains("✘ 2 blocked"), "{screen}");
        let github = screen
            .lines()
            .position(|l| l.contains("api.github.com"))
            .unwrap();
        let example = screen
            .lines()
            .position(|l| l.contains("allowed.example.com"))
            .unwrap();
        // By name the allowed host would come first.
        assert!(github < example, "blocked rows come first\n{screen}");
        assert!(screen.contains("curl"), "{screen}");
        assert!(
            screen.contains("Refused: nothing listens"),
            "details explain the result\n{screen}"
        );
    }

    #[test]
    fn the_cursor_moves_inside_the_page() {
        let mut store = Store::new(scent_core::event::now());
        let s = store.add_source("laptop", None, Scope::All);
        let me: std::net::IpAddr = "10.0.0.2".parse().unwrap();
        for id in 0..40u64 {
            let remote = std::net::IpAddr::from([93, 184, 216, id as u8]);
            let key = FlowKey {
                proto: Proto::Tcp,
                local: Endpoint::new(me, 40000 + id as u16),
                remote: Endpoint::new(remote, 443),
            };
            store.apply(
                s,
                Event::Flow(Flow::new(id, key, Direction::Egress, store.started)),
            );
        }
        let mut app = App::new("t".into(), None, false, false, &Filter::default());
        let press = |app: &mut App, code: KeyCode| {
            app.key(crossterm::event::KeyEvent::new(code, KeyModifiers::NONE))
        };
        press(&mut app, KeyCode::Char('2'));
        render(&mut app, &store, 160, 30);
        press(&mut app, KeyCode::End);
        render(&mut app, &store, 160, 30);
        let bottom = app.offset[1];
        assert!(bottom > 0);
        press(&mut app, KeyCode::Up);
        render(&mut app, &store, 160, 30);
        assert_eq!(app.offset[1], bottom, "one step up keeps the page");
    }

    #[test]
    fn the_mouse_reaches_tabs_columns_rows_chips_and_buttons() {
        use crate::app::{Hit, Mode};
        use crate::keys::Action;
        use crossterm::event::{MouseButton, MouseEvent, MouseEventKind};
        let store = fixture();
        let mut app = App::new("t".into(), None, false, false, &Filter::default());
        render(&mut app, &store, 160, 30);
        let click = |app: &mut App, hit: Hit| {
            let rect = app
                .hits
                .iter()
                .find(|(_, h)| *h == hit)
                .map(|(r, _)| *r)
                .unwrap_or_else(|| panic!("{hit:?} is not on screen"));
            let event = MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: rect.x,
                row: rect.y,
                modifiers: KeyModifiers::NONE,
            };
            assert!(app.mouse(event), "{hit:?} did nothing");
            render(app, &store, 160, 30);
        };
        let names = |app: &App| -> Vec<String> {
            app.rows.iter().map(|r| r.cells[1].text.clone()).collect()
        };
        click(&mut app, Hit::Column(1));
        let by_name = ["203.0.113.9", "allowed.example.com", "api.github.com"];
        assert_eq!(names(&app), by_name, "a column click sorts by it");
        click(&mut app, Hit::Column(1));
        let mut reversed = by_name;
        reversed.reverse();
        assert_eq!(names(&app), reversed, "a second click reverses");
        click(&mut app, Hit::Row(2));
        assert_eq!(app.selected[0], 2);
        let details = app.details;
        click(&mut app, Hit::Row(2));
        assert_ne!(app.details, details, "a second click toggles details");
        click(&mut app, Hit::Action(Action::Blocked));
        assert!(app.blocked_only);
        click(&mut app, Hit::Tab(1));
        assert_eq!(app.view, View::Flows);
        click(&mut app, Hit::Action(Action::Help));
        assert_eq!(app.mode, Mode::Help);
        let anywhere = MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: 0,
            row: 0,
            modifiers: KeyModifiers::NONE,
        };
        assert!(app.mouse(anywhere));
        assert_eq!(app.mode, Mode::Normal, "a click closes the help");
        let wheel = MouseEvent {
            kind: MouseEventKind::ScrollDown,
            column: 10,
            row: 10,
            modifiers: KeyModifiers::NONE,
        };
        app.mouse(wheel);
        assert_eq!(
            app.selected[1],
            app.rows.len() - 1,
            "the wheel stops at the last row"
        );
    }

    #[test]
    fn keys_switch_views_filter_and_toggle() {
        let store = fixture();
        let mut app = App::new("t".into(), None, false, false, &Filter::default());
        let press = |app: &mut App, code: KeyCode| {
            app.key(crossterm::event::KeyEvent::new(code, KeyModifiers::NONE))
        };
        press(&mut app, KeyCode::Char('2'));
        let screen = render(&mut app, &store, 160, 30);
        assert!(screen.contains("140.82.112.3:443"), "{screen}");
        press(&mut app, KeyCode::Char('/'));
        for c in "example".chars() {
            press(&mut app, KeyCode::Char(c));
        }
        press(&mut app, KeyCode::Enter);
        let screen = render(&mut app, &store, 160, 30);
        assert!(
            screen.contains("allowed.example.com") && !screen.contains("api.github.com"),
            "{screen}"
        );
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Char('1'));
        press(&mut app, KeyCode::Char('b'));
        let screen = render(&mut app, &store, 160, 30);
        assert!(!screen.contains("allowed.example.com"), "{screen}");
        press(&mut app, KeyCode::Char('?'));
        let screen = render(&mut app, &store, 160, 30);
        assert!(screen.contains("Keys"), "{screen}");
        press(&mut app, KeyCode::Char('q'));
        assert!(!app.quit, "the first key closes the help");
        press(&mut app, KeyCode::Char('q'));
        assert!(app.quit);
    }

    #[test]
    fn the_pods_view_lists_each_pod_with_its_node_and_probe() {
        use scent_core::event::SourceInfo;
        use scent_core::store::PodRef;
        let mut store = Store::new(scent_core::event::now());
        for (i, name) in ["web-1", "web-2"].iter().enumerate() {
            let id = i as SourceId;
            store.apply(
                id,
                Event::Source {
                    label: (*name).into(),
                    pod: Some(PodRef {
                        namespace: "shop".into(),
                        name: (*name).into(),
                        node: Some("node-a".into()),
                        workload: Some("deployment/web".into()),
                        ..PodRef::default()
                    }),
                },
            );
            store.apply(
                id,
                Event::Hello(SourceInfo {
                    backend: "afpacket".into(),
                    privileged: true,
                    ..SourceInfo::default()
                }),
            );
        }
        store.apply(
            1,
            Event::End {
                reason: Some("the pod is gone".into()),
            },
        );
        let mut app = App::new(
            "deployment/web in shop".into(),
            None,
            true,
            false,
            &Filter::default(),
        );
        app.key(crossterm::event::KeyEvent::new(
            KeyCode::Char('3'),
            KeyModifiers::NONE,
        ));
        let screen = render(&mut app, &store, 160, 30);
        assert!(screen.contains("3 Pods 2"), "{screen}");
        assert!(
            screen.contains("web-1") && screen.contains("web-2") && screen.contains("node-a"),
            "{screen}"
        );
        assert!(
            screen.contains("afpacket") && screen.contains("ended"),
            "{screen}"
        );
        assert!(screen.contains("1/2 pods"), "one probe ended\n{screen}");
    }

    #[test]
    fn small_terminals_get_a_message_and_narrow_ones_still_draw() {
        let store = fixture();
        let mut app = App::new("t".into(), None, false, false, &Filter::default());
        assert!(render(&mut app, &store, 40, 10).contains("at least"));
        let screen = render(&mut app, &store, 80, 24);
        assert!(screen.contains("Destinations"));
        // Narrow: whole columns drop out instead of being cut.
        assert!(
            screen.contains("8443/tcp") && screen.contains("STATUS"),
            "{screen}"
        );
        assert!(!screen.contains("ADDRESSES"), "{screen}");
        assert!(render(&mut app, &store, 200, 24).contains("ADDRESSES"));
    }
}
