//! Flood engine: checks that spoofing works, then fans a scenario out over sender threads by address family.

mod v4;
mod v6;

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::time::Duration;

use anyhow::Result;
use avi_gen::Scenario;

/// Family-aware preflight: verify the flood can actually be sent before the bench trusts a run.
pub fn preflight(server: IpAddr) -> Result<()> {
    match server {
        IpAddr::V4(_) => v4::check_raw(),
        IpAddr::V6(a) => v6::check(a),
    }
}

/// Dispatches the flood across `threads` sender threads (each at pps/threads) by server family.
#[allow(clippy::too_many_arguments)]
pub fn flood(
    server: IpAddr,
    sc: Scenario,
    pps: u64,
    dur: Duration,
    seed: u64,
    adaptive_src_pps: u64,
    threads: u64,
    sent: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
) -> Result<u64> {
    let n = threads.max(1);
    let per = (pps / n).max(1);
    let mut handles = Vec::new();
    for t in 0..n {
        let sent = sent.clone();
        let stop = stop.clone();
        let tseed = seed.wrapping_add(t.wrapping_mul(0x9e3779b97f4a7c15));
        handles.push(std::thread::spawn(move || match server {
            IpAddr::V4(dst) => v4::flood(dst, sc, per, dur, tseed, adaptive_src_pps, sent, stop),
            IpAddr::V6(dst) => v6::flood(dst, sc, per, dur, tseed, adaptive_src_pps, sent, stop),
        }));
    }
    let mut total = 0u64;
    for h in handles {
        total += h.join().ok().and_then(|r| r.ok()).unwrap_or(0);
    }
    Ok(total)
}
