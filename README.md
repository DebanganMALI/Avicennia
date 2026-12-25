<p align="center">
  <img src="assets/banner.jpg" alt="Avicennia: rooted in the kernel, standing in the flood" width="100%">
</p>

<p align="center">
  <a href="https://github.com/DebanganMALI/Avicennia/actions/workflows/ci.yml"><img src="https://github.com/DebanganMALI/Avicennia/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/datapath-eBPF%20%2F%20XDP-0f766e" alt="eBPF / XDP">
  <img src="https://img.shields.io/badge/Rust-1.95%2B-b45309" alt="Rust 1.95+">
  <img src="https://img.shields.io/badge/kernel-6.8%2B-334155" alt="Linux 6.8+">
  <img src="https://img.shields.io/badge/licence-MIT%20%2B%20GPL--2.0-4d7c0f" alt="MIT and GPL-2.0">
</p>

# Avicennia

Avicennia keeps a Linux DNS server answering real users during a query flood. It runs in the network driver, so bad packets are dropped before the kernel spends memory on them.

Most rate limiters ask how fast a source is sending. UDP source addresses are easy to forge, so attackers simply spread the load or borrow the victim's own prefix. Avicennia asks two other questions:

- **Who is this?** A source earns trust by proving it can receive replies, over TCP or with a DNS cookie.
- **What does this query cost?** Expensive queries use up more of the budget than cheap ones.

The name comes from a mangrove that lives through tidal floods and keeps most of the salt out at its roots.

## How it works

| Tier | Who | Treatment |
|---|---|---|
| T0 | Unknown sources | Fixed-memory sketch, small shared pool |
| T1 | Returning, well-behaved sources | Own rate limit, then prefix and pool limits |
| T2 | Proven by TCP or an RFC 9018 cookie | Reserved capacity, still limited per source |

An XDP program makes the decision on ingress. A tc program watches the server's replies on egress and records proofs. A Rust controller moves between `calm`, `guard` and `siege` as load changes, and the datapath keeps running if the controller stops.

## Build

Ubuntu 24.04 or Debian based, kernel 6.8 or newer.

```bash
make setup ROLE=target   # clang, libbpf, bpftool, Rust, Unbound
make build
make test test-c
make verify              # load through the kernel verifier
make e2e                 # smoke test on one machine
make floods redteam      # every flood shape, then attacks on the proof path
```

## Use

```bash
sudo ./target/release/avi up -i eth1 --shadow    # observe only, drops nothing
sudo ./target/release/avi stats
sudo ./target/release/avi why 10.53.0.20
sudo ./target/release/avi down -i eth1
```

Remove `--shadow` to enforce. Any setting left out of the policy file keeps its default. Policy lives in [`configs/avicennia.toml`](configs/avicennia.toml).

### Run as a service

```bash
sudo make install
sudo systemctl daemon-reload
sudo systemctl enable --now avicennia@eth1
```

Stopping the service detaches the filter.

| Command | Purpose |
|---|---|
| `avi up` / `down` | Attach or detach the datapath |
| `avi stats` / `top` | Counters once, or live |
| `avi why <ip>` | Explain how one source is treated |
| `avi mode <calm\|guard\|siege>` | Set the mode by hand |
| `avi cookie-secret <hex>` | Share the resolver's cookie secret |
| `avi serve` | Prometheus metrics and dashboard on `:9108` |
| `avi-gen` | Lab flood generator and prober |
| `avi-bench` | Tables and charts from raw runs |

## Status

Early and under active work. New benchmarks are being prepared. IPv6 traffic forged from the client's own prefix is the weakest case today.

Run the generator only on networks you own.

## Origin

Avicennia grew out of Segfault, which I built for AIORI Hackathon 3.

## Licence

MIT, except the kernel files marked `GPL-2.0` in `bpf/`. See [LICENSE](LICENSE) and [LICENSES](LICENSES/).
