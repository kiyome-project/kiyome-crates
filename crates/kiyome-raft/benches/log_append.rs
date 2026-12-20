//! Durable log append throughput: redb vs fjall (ADR-0003).
//!
//! Both engines fsync on every commit (redb immediate durability, fjall `SyncAll`).
//!
//! Run on a disk that honours fsync. In the dev container `/tmp` does not (fsync
//! takes about 1 µs there), so point `TMPDIR` at the target volume:
//!
//! ```sh
//! ./dev sh -c 'mkdir -p /cache/target/bench && TMPDIR=/cache/target/bench cargo bench -p kiyome-raft --bench log_append'
//! ```

#![allow(clippy::unwrap_used, clippy::print_stdout, clippy::cast_precision_loss)] // benchmark binary

use std::time::{Duration, Instant};

use fjall::{KeyspaceCreateOptions, PersistMode};
use redb::{ReadableDatabase, TableDefinition};

const LOGS: TableDefinition<u64, &[u8]> = TableDefinition::new("raft_logs");
const ENTRY_BYTES: usize = 300;
const TOTAL: u64 = 2048;

fn redb_append(batch: u64) -> Duration {
    let dir = tempfile::tempdir().unwrap();
    let db = redb::Database::create(dir.path().join("log.redb")).unwrap();
    let value = vec![7_u8; ENTRY_BYTES];
    let start = Instant::now();
    for chunk in 0..TOTAL / batch {
        let txn = db.begin_write().unwrap();
        {
            let mut table = txn.open_table(LOGS).unwrap();
            for i in 0..batch {
                table.insert(chunk * batch + i, value.as_slice()).unwrap();
            }
        }
        txn.commit().unwrap();
    }
    start.elapsed()
}

fn redb_read() -> Duration {
    let dir = tempfile::tempdir().unwrap();
    let db = redb::Database::create(dir.path().join("log.redb")).unwrap();
    let txn = db.begin_write().unwrap();
    {
        let mut table = txn.open_table(LOGS).unwrap();
        for i in 0..TOTAL {
            table.insert(i, [7_u8; ENTRY_BYTES].as_slice()).unwrap();
        }
    }
    txn.commit().unwrap();
    let start = Instant::now();
    let read = db.begin_read().unwrap();
    let table = read.open_table(LOGS).unwrap();
    let n = table.range(0..TOTAL).unwrap().count();
    assert_eq!(n as u64, TOTAL);
    start.elapsed()
}

fn fjall_append(batch: u64) -> Duration {
    let dir = tempfile::tempdir().unwrap();
    let db = fjall::Database::builder(dir.path()).open().unwrap();
    let logs = db
        .keyspace("raft_logs", KeyspaceCreateOptions::default)
        .unwrap();
    let value = vec![7_u8; ENTRY_BYTES];
    let start = Instant::now();
    for chunk in 0..TOTAL / batch {
        let mut wb = db.batch().durability(Some(PersistMode::SyncAll));
        for i in 0..batch {
            wb.insert(&logs, (chunk * batch + i).to_be_bytes(), value.as_slice());
        }
        wb.commit().unwrap();
    }
    start.elapsed()
}

fn fjall_read() -> Duration {
    let dir = tempfile::tempdir().unwrap();
    let db = fjall::Database::builder(dir.path()).open().unwrap();
    let logs = db
        .keyspace("raft_logs", KeyspaceCreateOptions::default)
        .unwrap();
    let mut wb = db.batch();
    for i in 0..TOTAL {
        wb.insert(&logs, i.to_be_bytes(), [7_u8; ENTRY_BYTES].as_slice());
    }
    wb.commit().unwrap();
    let start = Instant::now();
    let n = logs.range(0_u64.to_be_bytes()..TOTAL.to_be_bytes()).count();
    assert_eq!(n as u64, TOTAL);
    start.elapsed()
}

fn rate(entries: u64, elapsed: Duration) -> String {
    format!("{:>10.0} entries/s", entries as f64 / elapsed.as_secs_f64())
}

fn best_of(runs: usize, f: impl Fn() -> Duration) -> Duration {
    (0..runs).map(|_| f()).min().unwrap()
}

fn main() {
    println!("{TOTAL} entries of {ENTRY_BYTES} bytes, durable commits, best of 3\n");
    println!("{:<28} {:>20} {:>20}", "case", "redb", "fjall");
    for batch in [1, 16, 64] {
        let r = best_of(3, || redb_append(batch));
        let f = best_of(3, || fjall_append(batch));
        println!(
            "{:<28} {:>20} {:>20}",
            format!("append, batch {batch}"),
            rate(TOTAL, r),
            rate(TOTAL, f)
        );
    }
    let r = best_of(3, redb_read);
    let f = best_of(3, fjall_read);
    println!(
        "{:<28} {:>20} {:>20}",
        "range read",
        rate(TOTAL, r),
        rate(TOTAL, f)
    );
}
