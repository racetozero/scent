//! Regression tests for fixed bugs, one per bug; each names its fix commit.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use scent_core::event::{Direction, Endpoint, Event, Flow, FlowKey, ProcInfo, Proto, Status};
use scent_core::store::{Filter, Scope, Store};

use crate::app::App;

fn press(app: &mut App, code: KeyCode) {
    app.key(KeyEvent::new(code, KeyModifiers::NONE));
}

fn flow(id: u64, local: Endpoint, remote: Endpoint, direction: Direction, store: &Store) -> Flow {
    let key = FlowKey {
        proto: Proto::Tcp,
        local,
        remote,
    };
    let mut flow = Flow::new(id, key, direction, store.started);
    flow.status = Status::Open;
    flow
}

/// 875c915: the Processes view counted every client of a local server as a
/// destination of its own.
#[test]
fn the_processes_view_counts_a_servers_clients_as_one_destination() {
    let mut store = Store::new(scent_core::event::now());
    let s = store.add_source("laptop", None, Scope::All);
    let server = Endpoint::new("10.0.0.2".parse().unwrap(), 8080);
    for id in 1..=3u8 {
        let client = Endpoint::new([10, 0, 0, 10 + id].into(), 50000);
        let mut f = flow(u64::from(id), server, client, Direction::Ingress, &store);
        f.pid = Some(7);
        store.apply(s, Event::Flow(f));
    }
    let mut app = App::new("t".into(), None, false, false, &Filter::default());
    press(&mut app, KeyCode::Char('3'));
    app.refresh(&store);
    assert_eq!(app.rows.len(), 1, "one process");
    // Columns: process, pid, flows, destinations.
    let cells: Vec<&str> = app.rows[0].cells.iter().map(|c| c.text.as_str()).collect();
    assert_eq!(cells[2..4], ["3", "1"], "3 flows to 1 service: {cells:?}");
}

/// 4dcee0d: an attributed and an unattributed destination with the same
/// host and port had one row key, so the selection jumped from the second to
/// the first on every rebuild.
#[test]
fn a_selected_row_stays_put_when_the_same_host_is_also_unattributed() {
    let mut store = Store::new(scent_core::event::now());
    let s = store.add_source(
        "laptop",
        None,
        Scope::Processes {
            pids: vec![42],
            names: Vec::new(),
            children: true,
        },
    );
    store.apply(
        s,
        Event::Proc(ProcInfo {
            pid: 42,
            name: "curl".into(),
            ..ProcInfo::default()
        }),
    );
    let me = "10.0.0.2".parse().unwrap();
    let remote = Endpoint::new("93.184.216.34".parse().unwrap(), 443);
    for (id, pid) in [(1, Some(42)), (2, None)] {
        let mut f = flow(
            id,
            Endpoint::new(me, 40000 + id as u16),
            remote,
            Direction::Egress,
            &store,
        );
        f.sni = Some("example.com".into());
        f.pid = pid;
        store.apply(s, Event::Flow(f));
    }
    let mut app = App::new("t".into(), None, false, false, &Filter::default());
    app.refresh(&store);
    assert_eq!(app.rows.len(), 2, "attributed and unattributed rows");
    press(&mut app, KeyCode::Down);
    assert_eq!(app.selected[0], 1);
    // Any rebuild of the rows (here: choosing the same view again).
    press(&mut app, KeyCode::Char('1'));
    app.refresh(&store);
    assert_eq!(app.selected[0], 1, "the selection stays on the second row");
}
