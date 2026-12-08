//! The platform-free half of scent.
//!
//! Capture backends hand raw packets (or socket-table rows) to a
//! [`tracker::Tracker`], which keeps one compact record per flow and emits
//! [`event::Event`] batches. A [`store::Store`] applies those batches, joins
//! flows with DNS answers, TLS server names and process owners, and builds the
//! allowlist [`report::Report`] that a firewall request needs.
//!
//! The same events cross the wire from a Kubernetes probe to the local CLI as
//! JSON lines, so a pod, a node and the local machine share one pipeline.

pub mod addr;
pub mod dns;
pub mod event;
#[cfg(test)]
mod golden;
pub mod http;
pub mod parse;
#[cfg(test)]
mod proptests;
pub mod quic;
pub mod report;
pub mod store;
pub mod tls;
pub mod tracker;

pub use event::{Direction, Endpoint, Event, Flow, FlowKey, Proto, Status, Ts};
