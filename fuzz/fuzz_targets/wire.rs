//! The JSON lines a Kubernetes probe sends: a probe on a compromised node
//! controls every field. Each line that decodes goes into the store, then
//! every report format is rendered.
#![no_main]

use libfuzzer_sys::fuzz_target;
use scent_core::event::Event;
use scent_core::report::{self, Format};
use scent_core::store::{Filter, Scope, Store};

fuzz_target!(|data: &[u8]| {
    let mut store = Store::new(0);
    let scoped = data.first().is_some_and(|b| b & 1 == 1);
    let scope = if scoped {
        Scope::Processes { pids: vec![1, 2], names: vec!["cur".into()], children: true }
    } else {
        Scope::All
    };
    let source = store.add_source("probe", None, scope);
    for line in data.split(|&b| b == b'\n') {
        if let Ok(event) = serde_json::from_slice::<Event>(line) {
            // A second source id from the line length: sources are created
            // on demand, up to the id the event names.
            let to = if line.len() % 5 == 0 { source + 1 } else { source };
            store.apply(to, event);
        }
    }
    for filter in [Filter::default(), Filter { only_blocked: true, external_only: true, ..Filter::default() }] {
        let report = report::build(&store, &report::Options { target: "fuzz".into(), filter, ended: u64::MAX });
        for format in [Format::Table, Format::Markdown, Format::Csv, Format::Json, Format::Ndjson, Format::List] {
            let _ = report::render(&report, format);
        }
    }
});
