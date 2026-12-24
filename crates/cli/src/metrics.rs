//! `avi serve`: Prometheus /metrics and a small self-refreshing dashboard on localhost.

use std::io::{Read, Write};
use std::net::TcpListener;

use anyhow::{Context, Result, bail};
use avi_core::maps::is_loaded;
use avi_core::stats::{ObsStats, Stats};

/// Dashboard page; it polls /metrics from the browser.
const DASHBOARD: &str = include_str!("dashboard.html");

/// Serves Prometheus metrics at /metrics and a tiny auto-refreshing HTML page at / on localhost.
pub fn serve(port: u16) -> Result<()> {
    if !is_loaded() {
        bail!("datapath not attached");
    }
    let listener =
        TcpListener::bind(("127.0.0.1", port)).with_context(|| format!("bind 127.0.0.1:{port}"))?;
    println!("serving metrics on http://127.0.0.1:{port}/ (Ctrl-C to stop)");
    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(s) => s,
            Err(_) => continue,
        };
        let mut buf = [0u8; 1024];
        let n = stream.read(&mut buf).unwrap_or(0);
        let req = String::from_utf8_lossy(&buf[..n]);
        let path = req.split_whitespace().nth(1).unwrap_or("/");
        let (ctype, body) = if path.starts_with("/metrics") {
            ("text/plain; version=0.0.4", metrics_text())
        } else {
            ("text/html; charset=utf-8", DASHBOARD.to_string())
        };
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes());
    }
    Ok(())
}

/// Writes the HELP and TYPE lines of one metric.
fn header(out: &mut String, name: &str, kind: &str, help: &str) {
    out.push_str(&format!(
        "# HELP avicennia_{name} {help}\n# TYPE avicennia_{name} {kind}\n"
    ));
}

/// Renders the counters in Prometheus exposition format.
fn metrics_text() -> String {
    let s = Stats::read().unwrap_or_default();
    let o = ObsStats::read().unwrap_or_default();
    let mut out = String::new();
    header(
        &mut out,
        "ingress_total",
        "counter",
        "Ingress packets by outcome.",
    );
    for name in avi_core::stats::REASONS {
        out.push_str(&format!(
            "avicennia_ingress_total{{reason=\"{name}\"}} {}\n",
            s.get(name)
        ));
    }
    header(
        &mut out,
        "egress_total",
        "counter",
        "Server replies by kind.",
    );
    for name in avi_core::stats::OBS {
        out.push_str(&format!(
            "avicennia_egress_total{{kind=\"{name}\"}} {}\n",
            o.get(name)
        ));
    }
    header(
        &mut out,
        "admitted_total",
        "counter",
        "Queries passed to the server.",
    );
    out.push_str(&format!("avicennia_admitted_total {}\n", s.admitted()));
    header(
        &mut out,
        "blocked_total",
        "counter",
        "Queries dropped or slipped.",
    );
    out.push_str(&format!("avicennia_blocked_total {}\n", s.blocked()));
    header(
        &mut out,
        "nxdomain_ratio",
        "gauge",
        "Share of replies that were NXDOMAIN.",
    );
    out.push_str(&format!(
        "avicennia_nxdomain_ratio {:.4}\n",
        o.nxdomain_ratio()
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_metric_has_a_type() {
        let text = metrics_text();
        for line in text.lines().filter(|l| !l.starts_with('#')) {
            let name = line.split(['{', ' ']).next().unwrap();
            assert!(text.contains(&format!("# TYPE {name} ")), "{name}");
        }
    }
}
