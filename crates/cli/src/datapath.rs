//! Attaches and detaches the XDP program and the tc-egress observer, keeping maps pinned.
#![allow(unsafe_code)]

use std::ffi::{CStr, CString};
use std::net::IpAddr;
use std::path::Path;

use anyhow::{Context, Result, bail};
use libbpf_rs::{Object, ObjectBuilder, TC_EGRESS, TcHookBuilder, Xdp, XdpFlags};
use std::os::fd::AsFd;

use avi_core::{PIN_DIR, ensure_pin_dir, maps};

/// Resolves an interface name to its index.
pub fn ifindex(name: &str) -> Result<i32> {
    let c = CString::new(name)?;
    let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
    if idx == 0 {
        bail!("no interface named '{name}'");
    }
    Ok(idx as i32)
}

/// Loads the embedded object, pinning persistent maps; returns the live Object.
fn load(obj_bytes: &[u8]) -> Result<Object> {
    ensure_pin_dir()?;
    let mut builder = ObjectBuilder::default();
    let mut open = builder
        .open_memory(obj_bytes)
        .context("open embedded object")?;
    for mut m in open.maps_mut() {
        let name = m.name().to_string_lossy().to_string();
        if name.starts_with("av_") && name != "av_buf" && name != "av_slip_ctr" {
            let path = Path::new(PIN_DIR).join(&name);
            // Reuse an already-pinned map so state survives a controller restart.
            if path.exists() {
                m.reuse_pinned_map(&path).ok();
            } else {
                m.set_pin_path(&path).ok();
            }
        }
    }
    open.load().context("load/verify BPF object")
}

/// Attaches XDP (native if the driver allows, else generic) and the tc egress observer.
pub fn attach(iface: &str, obj_bytes: &[u8]) -> Result<()> {
    let idx = ifindex(iface)?;
    let obj = load(obj_bytes)?;

    let xdp_prog = obj
        .progs()
        .find(|p| p.name().to_string_lossy() == "avicennia_xdp")
        .context("avicennia_xdp missing")?;
    let tc_prog = obj
        .progs()
        .find(|p| p.name().to_string_lossy() == "avicennia_tc")
        .context("avicennia_tc missing")?;

    // Clear any XDP program left over from a previous run so the mode is never ambiguous.
    let _ = detach_xdp(idx);

    // XDP: try native/driver mode, fall back to generic (SKB) mode.
    let xdp = Xdp::new(xdp_prog.as_fd());
    if xdp.attach(idx, XdpFlags::DRV_MODE).is_err() {
        xdp.attach(idx, XdpFlags::SKB_MODE)
            .context("attach XDP (native and generic both failed)")?;
        eprintln!(
            "note: attached XDP in generic mode (no native XDP — on hv_netvsc run: ethtool -K <iface> lro off gro off)"
        );
    }

    // tc clsact egress hook for the observer.
    let mut hook = TcHookBuilder::new(tc_prog.as_fd())
        .ifindex(idx)
        .replace(true)
        .handle(1)
        .priority(1)
        .hook(TC_EGRESS);
    hook.create().ok(); // clsact may already exist; ignore.
    hook.attach().context("attach tc egress observer")?;

    for (ip, prefix) in local_nets(iface)? {
        maps::add_local_net(ip, prefix)?;
    }

    // Programs stay attached in the kernel after this object drops.
    std::mem::forget(obj);
    Ok(())
}

/// Lists the networks directly attached to an interface as (address, prefix length).
fn local_nets(iface: &str) -> Result<Vec<(IpAddr, u32)>> {
    let mut nets = Vec::new();
    let mut head = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(std::io::Error::last_os_error()).context("list interface addresses");
    }
    let mut cur = head;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) };
        if name.to_bytes() != iface.as_bytes() {
            continue;
        }
        if let (Some(ip), Some(mask)) = (sock_ip(ifa.ifa_addr), sock_ip(ifa.ifa_netmask)) {
            nets.push((ip, mask_bits(mask)));
        }
    }
    unsafe { libc::freeifaddrs(head) };
    Ok(nets)
}

/// Reads the IP out of a sockaddr, or None for other families.
fn sock_ip(sa: *const libc::sockaddr) -> Option<IpAddr> {
    if sa.is_null() {
        return None;
    }
    match unsafe { (*sa).sa_family } as i32 {
        libc::AF_INET => {
            let v4 = unsafe { &*(sa as *const libc::sockaddr_in) };
            Some(IpAddr::from(v4.sin_addr.s_addr.to_ne_bytes()))
        }
        libc::AF_INET6 => {
            let v6 = unsafe { &*(sa as *const libc::sockaddr_in6) };
            Some(IpAddr::from(v6.sin6_addr.s6_addr))
        }
        _ => None,
    }
}

/// Prefix length of a netmask.
fn mask_bits(mask: IpAddr) -> u32 {
    match mask {
        IpAddr::V4(m) => u32::from(m).leading_ones(),
        IpAddr::V6(m) => u128::from(m).leading_ones(),
    }
}

/// Detaches the XDP program and the tc egress observer.
pub fn detach(iface: &str) -> Result<()> {
    let idx = ifindex(iface)?;
    let _ = detach_xdp(idx);
    // Remove only our own filter; other tools may share the clsact qdisc.
    let _ = std::process::Command::new("tc")
        .args([
            "filter", "del", "dev", iface, "egress", "pref", "1", "handle", "1", "bpf",
        ])
        .stderr(std::process::Stdio::null())
        .status();
    Ok(())
}

/// Removes any XDP program from an interface, whatever mode it was attached in.
fn detach_xdp(idx: i32) -> Result<()> {
    // A program attached in a specific mode only detaches with that mode's flag, so try each.
    const XDP_FLAGS_SKB_MODE: u32 = 2;
    const XDP_FLAGS_DRV_MODE: u32 = 4;
    unsafe {
        libbpf_sys::bpf_xdp_detach(idx, XDP_FLAGS_DRV_MODE, std::ptr::null());
        libbpf_sys::bpf_xdp_detach(idx, XDP_FLAGS_SKB_MODE, std::ptr::null());
        libbpf_sys::bpf_xdp_detach(idx, 0, std::ptr::null());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_is_a_local_net() {
        let nets = local_nets("lo").unwrap();
        assert!(nets.contains(&("127.0.0.1".parse().unwrap(), 8)));
    }
}
