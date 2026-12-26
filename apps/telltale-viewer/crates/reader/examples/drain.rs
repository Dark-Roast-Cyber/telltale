//! Reads a whole log and prints what it cost: `cargo run --release -p telltale-reader --example drain LOG`.

use std::time::Instant;

use telltale_reader::{LogReader, Progress, Query, Store};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args_os().nth(1).ok_or("give a log")?;
    let polls_allowed: u32 = std::env::args().nth(2).map_or(Ok(u32::MAX), |n| n.parse())?;
    let mut reader = LogReader::open(path)?;
    let mut store = Store::default();
    let mut batches = Vec::new();
    let start = Instant::now();
    let (mut polls, mut bytes) = (0, 0);
    loop {
        let (batch, progress) = reader.poll()?;
        polls += 1;
        bytes += batch.bytes_read;
        batches.push(batch);
        if progress != Progress::Reading || polls >= polls_allowed {
            println!("{polls} polls, {bytes} bytes, ended {progress:?}, read in {:?}", start.elapsed());
            break;
        }
    }
    let start = Instant::now();
    store.apply(&batches);
    println!(
        "{} events, {} findings, {} sessions, {} lines rejected, grouped in {:?}",
        store.events().len(),
        store.findings().len(),
        store.session_count(),
        store.rejected(),
        start.elapsed()
    );
    for q in ["severity:high exfil", "collector.example", "nothing-like-this"] {
        let start = Instant::now();
        let hits = store.search(&Query::parse(q)).len();
        println!("{q:?}: {hits} in {:?}", start.elapsed());
    }
    Ok(())
}
