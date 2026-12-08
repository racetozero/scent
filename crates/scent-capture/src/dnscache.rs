//! Windows: host names without packet capture, from the DNS client cache.
//!
//! `Get-DnsClientCache` lists every name the machine resolved and the
//! addresses it got, with no administrator rights. Reading it every few
//! seconds gives the socket poller names for the addresses it sees.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use scent_core::event::{self, DnsRecord, Endpoint, Event};

use crate::Shared;

const EVERY: Duration = Duration::from_secs(3);

/// Parse `Get-DnsClientCache | Select Entry,Data,Type | ConvertTo-Json`.
pub(crate) fn parse(json: &str) -> Vec<(String, IpAddr)> {
    let value: serde_json::Value = match serde_json::from_str(json) {
        Ok(value) => value,
        Err(_) => return Vec::new(),
    };
    let items = match value {
        serde_json::Value::Array(items) => items,
        single @ serde_json::Value::Object(_) => vec![single],
        _ => return Vec::new(),
    };
    items
        .iter()
        .filter_map(|item| {
            let kind = item.get("Type")?.as_u64()?;
            if kind != 1 && kind != 28 {
                return None;
            }
            let name = scent_core::addr::host_name(item.get("Entry")?.as_str()?.as_bytes())?;
            let ip = item.get("Data")?.as_str()?.parse().ok()?;
            Some((name, ip))
        })
        .collect()
}

pub(crate) fn spawn(shared: Arc<Shared>) -> JoinHandle<()> {
    std::thread::Builder::new()
        .name("scent-dnscache".into())
        .spawn(move || {
            let mut seen: HashSet<(String, IpAddr)> = HashSet::new();
            let unknown = Endpoint::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
            while !shared.stopped() {
                let output = std::process::Command::new("powershell")
                    .args([
                        "-NoProfile",
                        "-NonInteractive",
                        "-Command",
                        "Get-DnsClientCache | Select-Object Entry,Data,Type | ConvertTo-Json -Compress",
                    ])
                    .output();
                let output = match output {
                    Ok(output) if output.status.success() => output,
                    // PowerShell missing or blocked by policy: say so once
                    // and stop, instead of trying every few seconds.
                    failed => {
                        let reason = match failed {
                            Ok(output) => String::from_utf8_lossy(&output.stderr).trim().to_owned(),
                            Err(error) => error.to_string(),
                        };
                        shared.send(vec![Event::Warning {
                            message: format!("cannot read the DNS client cache with PowerShell ({reason}); destinations have no host names"),
                        }]);
                        break;
                    }
                };
                let now = event::now();
                let events: Vec<Event> = parse(&String::from_utf8_lossy(&output.stdout))
                    .into_iter()
                    .filter(|pair| seen.insert(pair.clone()))
                    .map(|(name, ip)| {
                        Event::Dns(DnsRecord {
                            ts: now,
                            name,
                            qtype: if ip.is_ipv4() { 1 } else { 28 },
                            answered: true,
                            rcode: 0,
                            ips: vec![ip],
                            cnames: Vec::new(),
                            ttl: 0,
                            client: unknown,
                            server: unknown,
                        })
                    })
                    .collect();
                if !shared.send(events) {
                    break;
                }
                let mut slept = Duration::ZERO;
                while slept < EVERY && !shared.stopped() {
                    std::thread::sleep(Duration::from_millis(100));
                    slept += Duration::from_millis(100);
                }
            }
        })
        .expect("spawn the DNS cache reader")
}

#[cfg(test)]
mod tests {
    #[test]
    fn reads_the_cache_json() {
        let json = r#"[{"Entry":"api.github.com","Data":"140.82.112.6","Type":1},{"Entry":"x","Data":"y","Type":5}]"#;
        let pairs = super::parse(json);
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].0, "api.github.com");
    }
}
