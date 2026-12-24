//! Typed access to the pinned maps.

use std::net::IpAddr;
use std::path::Path;

use anyhow::{Context, Result, bail};
use libbpf_rs::{MapCore, MapFlags, MapHandle};

use crate::config::Config;
use crate::{PIN_DIR, pin_path};

/// Opens one pinned map by name, erroring if it is absent.
pub fn open_pinned(name: &str) -> Result<MapHandle> {
    let path = pin_path(name);
    MapHandle::from_pinned_path(&path)
        .with_context(|| format!("open pinned map {}", path.display()))
}

/// True if the datapath is currently loaded (its config map is pinned).
pub fn is_loaded() -> bool {
    pin_path("av_cfg").exists()
}

/// Writes the config into av_cfg slot 0.
pub fn write_config(cfg: &Config) -> Result<()> {
    let map = open_pinned("av_cfg")?;
    crate::check_value_size(&map, crate::CONFIG_SIZE)?;
    map.update(&0u32.to_ne_bytes(), &cfg.to_bytes(), MapFlags::ANY)
        .context("write av_cfg")?;
    Ok(())
}

/// Monotonic time in ns, the same clock the datapath stamps entries with.
#[allow(unsafe_code)]
fn now_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

/// Looks up a source's state in T1 and returns (strikes, queries, banned) if present.
pub fn source_state(ip: IpAddr) -> Result<Option<(u32, u32, bool)>> {
    let map = open_pinned("av_t1")?;
    let key = crate::addr_bytes(ip);
    match map.lookup(&key, MapFlags::ANY)? {
        Some(v) => {
            if v.len() < crate::SRC_SIZE {
                bail!("av_t1 value too small");
            }
            let ban_until = crate::rd_u64(&v, 24);
            let strikes = crate::rd_u32(&v, 32);
            let queries = crate::rd_u32(&v, 36);
            Ok(Some((strikes, queries, ban_until > now_ns())))
        }
        None => Ok(None),
    }
}

/// Returns true if an IP currently has a live proven (T2) entry.
pub fn is_proven(ip: IpAddr) -> Result<bool> {
    let map = open_pinned("av_t2")?;
    Ok(map
        .lookup(&crate::addr_bytes(ip), MapFlags::ANY)?
        .is_some_and(|v| crate::rd_u64(&v, 0) > now_ns()))
}

/// Writes the 16-byte DNS-cookie secret and enables cookie validation.
pub fn write_secret(key: &[u8; 16], enabled: bool) -> Result<()> {
    let map = open_pinned("av_secret")?;
    let mut v = vec![0u8; 24];
    v[..16].copy_from_slice(key);
    v[16..20].copy_from_slice(&(enabled as u32).to_ne_bytes());
    map.update(&0u32.to_ne_bytes(), &v, MapFlags::ANY)
        .context("write av_secret")?;
    Ok(())
}

/// Unpins every Avicennia map, detaching the datapath state.
pub fn unpin_all() -> Result<()> {
    let dir = Path::new(PIN_DIR);
    if !dir.exists() {
        return Ok(());
    }
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        let _ = std::fs::remove_file(&path);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_moves_forward() {
        let a = now_ns();
        std::thread::sleep(std::time::Duration::from_millis(2));
        assert!(now_ns() >= a + 2_000_000);
    }
}
