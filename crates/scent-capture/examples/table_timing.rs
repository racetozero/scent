//! How long one socket-table read takes on this machine.
fn main() {
    let mut table = scent_capture::sockets::Table::new(None, None);
    let mut times = Vec::new();
    let mut count = 0;
    for _ in 0..20 {
        let started = std::time::Instant::now();
        count = table.refresh().map_or(0, <[_]>::len);
        times.push(started.elapsed());
    }
    times.sort();
    println!(
        "{count} sockets; median {:?}, max {:?}",
        times[10], times[19]
    );
}
