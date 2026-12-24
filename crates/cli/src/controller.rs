//! Controller loop: watches the observer, moves between CALM/GUARD/SIEGE, reprices zones.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::Result;
use avi_core::config::{Config, Mode};
use avi_core::stats::{ObsStats, Stats};
use avi_core::{Algo, Policy, maps};
use libbpf_rs::{MapCore, MapFlags};

/// Reads config, flips only the mode field, writes it back (used by `avi mode`).
pub fn set_mode_only(mode: Mode) -> Result<()> {
    // Patch only the mode word so the rest of the live policy is untouched.
    let map = maps::open_pinned("av_cfg")?;
    if let Some(v) = map.lookup(&0u32.to_ne_bytes(), MapFlags::ANY)? {
        let mut b = v;
        b[4..8].copy_from_slice(&mode.raw().to_le_bytes());
        map.update(&0u32.to_ne_bytes(), &b, MapFlags::ANY)?;
    }
    Ok(())
}

/// Installs a Ctrl-C handler that flips the flag.
fn on_signal(flag: Arc<AtomicBool>) {
    let f = flag.clone();
    let _ = ctrlc_lite(move || f.store(true, Ordering::Relaxed));
}

/// Minimal SIGINT/SIGTERM handler without extra crates.
fn ctrlc_lite<F: Fn() + Send + Sync + 'static>(f: F) -> Result<()> {
    use std::sync::OnceLock;
    static CB: OnceLock<Box<dyn Fn() + Send + Sync>> = OnceLock::new();
    let _ = CB.set(Box::new(f));
    extern "C" fn handler(_sig: libc::c_int) {
        if let Some(cb) = CB.get() {
            cb();
        }
    }
    unsafe {
        libc::signal(libc::SIGINT, handler as *const () as usize);
        libc::signal(libc::SIGTERM, handler as *const () as usize);
    }
    Ok(())
}

/// Runs the controller until `seconds` elapse (0 = until signalled).
pub fn run(policy: Policy, algo: Algo, shadow: bool, seconds: u64) -> Result<()> {
    let stop = Arc::new(AtomicBool::new(false));
    on_signal(stop.clone());

    let cap = policy.capacity_qps.max(1.0);
    let mut mode = Mode::Guard;
    let mut stable_since = Instant::now();
    let mut last = Stats::read().unwrap_or_default();
    let mut last_obs = ObsStats::read().unwrap_or_default();
    let mut zones = HashMap::new();
    let mut last_t = Instant::now();
    let start = Instant::now();
    let tick = Duration::from_millis(500);
    println!(
        "controller: capacity={:.0} qps, tick 500ms (Ctrl-C to detach)",
        cap
    );

    while !stop.load(Ordering::Relaxed) {
        std::thread::sleep(tick);
        if seconds > 0 && start.elapsed() >= Duration::from_secs(seconds) {
            break;
        }
        let now = Stats::read().unwrap_or_default();
        let obs = ObsStats::read().unwrap_or_default();
        let dt = last_t.elapsed().as_secs_f64().max(1e-3);
        let admit_rate = (now.admitted().saturating_sub(last.admitted())) as f64 / dt;
        let block_rate = (now.blocked().saturating_sub(last.blocked())) as f64 / dt;
        let ratio = response_ratio(
            obs.get("resp").saturating_sub(last_obs.get("resp")),
            obs.get("servfail").saturating_sub(last_obs.get("servfail")),
        );

        let want = decide(mode, admit_rate, block_rate, cap, ratio, &mut stable_since);
        if want != mode {
            let total = admit_rate + block_rate;
            println!(
                "mode {} -> {} (admit={:.0}qps, dropping {:.0}% of {:.0}k pps, resp_ratio={:.2})",
                mode.name(),
                want.name(),
                admit_rate,
                100.0 * block_rate / total.max(1.0),
                total / 1000.0,
                ratio
            );
            mode = want;
            stable_since = Instant::now();
        }

        refresh_zone_costs(&mut zones, policy.cost_big);

        let cfg = Config::from_policy(&policy, algo, mode, shadow);
        let _ = maps::write_config(&cfg);
        last = now;
        last_obs = obs;
        last_t = Instant::now();
    }
    println!("controller stopped; datapath stays attached (run `avi down` to remove)");
    Ok(())
}

/// Share of recent replies that were not server failures; 1.0 when there were none.
fn response_ratio(resp: u64, servfail: u64) -> f64 {
    if resp == 0 {
        return 1.0;
    }
    1.0 - servfail as f64 / resp as f64
}

/// Picks the next mode: escalate at once, de-escalate after 10s stable.
fn decide(
    cur: Mode,
    admit: f64,
    blocked: f64,
    cap: f64,
    ratio: f64,
    stable_since: &mut Instant,
) -> Mode {
    let load = admit / cap;
    let total = admit + blocked;
    let drop_frac = if total > 1.0 { blocked / total } else { 0.0 };
    // Dropping most of the offered traffic is itself proof of a volumetric flood.
    let busy = load >= 0.7 || drop_frac > 0.2 || ratio < 0.98;
    let under_attack = drop_frac > 0.6 || ratio < 0.85;
    let escalate = match cur {
        Mode::Calm => busy.then_some(Mode::Guard),
        Mode::Guard => under_attack.then_some(Mode::Siege),
        Mode::Siege => None,
    };
    if let Some(up) = escalate {
        return up;
    }
    let calm_ok = load < 0.5 && drop_frac < 0.05 && ratio >= 0.99;
    let guard_ok = drop_frac < 0.15 && ratio >= 0.95;
    let settled = stable_since.elapsed() >= Duration::from_secs(10);
    match cur {
        Mode::Siege if settled && guard_ok => Mode::Guard,
        Mode::Guard if settled && calm_ok => Mode::Calm,
        _ => {
            if !matches!(cur, Mode::Calm) && !calm_ok {
                *stable_since = Instant::now();
            }
            cur
        }
    }
}

/// Recent reply counts of one zone.
struct Zone {
    resp: u64,
    nx: u64,
    at: Instant,
}

/// Cost multiplier for a zone from its recent replies; heavy NXDOMAIN means a random-name flood.
fn zone_price(resp: u64, nx: u64, cost_big: u32) -> u32 {
    if resp < 50 {
        return 1;
    }
    match nx as f64 / resp as f64 {
        r if r > 0.5 => cost_big.max(4),
        r if r > 0.2 => 2,
        _ => 1,
    }
}

/// Reprices each zone after 50 new replies or 10 s, so a finished attack stops costing.
fn refresh_zone_costs(seen: &mut HashMap<u32, Zone>, cost_big: u32) {
    let (Ok(stats), Ok(costs)) = (
        maps::open_pinned("av_zone_stats"),
        maps::open_pinned("av_zone_cost"),
    ) else {
        return;
    };
    let mut live = HashSet::new();
    for key in stats.keys() {
        let Ok(Some(v)) = stats.lookup(&key, MapFlags::ANY) else {
            continue;
        };
        if key.len() < 4 || v.len() < 16 {
            continue;
        }
        let zone = u32::from_ne_bytes(key[..4].try_into().unwrap());
        let resp = u64::from_ne_bytes(v[..8].try_into().unwrap());
        let nx = u64::from_ne_bytes(v[8..16].try_into().unwrap());
        live.insert(zone);
        let last = seen.entry(zone).or_insert(Zone {
            resp: 0,
            nx: 0,
            at: Instant::now(),
        });
        let new = resp.saturating_sub(last.resp);
        if new < 50 && last.at.elapsed() < Duration::from_secs(10) {
            continue;
        }
        let price = zone_price(new, nx.saturating_sub(last.nx), cost_big);
        let _ = costs.update(&key, &price.to_ne_bytes(), MapFlags::ANY);
        *last = Zone {
            resp,
            nx,
            at: Instant::now(),
        };
    }
    // Forget zones the kernel map has evicted.
    seen.retain(|zone, _| {
        let keep = live.contains(zone);
        if !keep {
            let _ = costs.delete(&zone.to_ne_bytes());
        }
        keep
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escalates_to_siege_when_dropping_most_traffic() {
        let mut t = Instant::now();
        // Admitting a little, dropping a lot (volumetric flood) -> SIEGE, even with a healthy ratio.
        let m = decide(Mode::Guard, 2_000.0, 180_000.0, 20_000.0, 1.0, &mut t);
        assert_eq!(m, Mode::Siege);
    }

    #[test]
    fn zone_price_follows_recent_replies() {
        assert_eq!(zone_price(100, 90, 3), 4);
        assert_eq!(zone_price(100, 30, 3), 2);
        assert_eq!(zone_price(100, 5, 3), 1);
        // Too few replies to judge.
        assert_eq!(zone_price(10, 10, 3), 1);
    }

    #[test]
    fn response_ratio_counts_failures() {
        assert_eq!(response_ratio(0, 0), 1.0);
        assert_eq!(response_ratio(100, 25), 0.75);
    }

    #[test]
    fn stays_guard_when_quiet() {
        let mut t = Instant::now();
        let m = decide(Mode::Guard, 1_000.0, 10.0, 20_000.0, 1.0, &mut t);
        assert_eq!(m, Mode::Guard);
    }
}
