#!/usr/bin/env bash
# Red-team checks of the proof path (cookie flood, cookie-less flood from a proven IP, stale cookie). Needs root.
set -uo pipefail

AVI="${AVI:-target/release/avi}"
PPS="${PPS:-5000}"
SECS="${SECS:-5}"
SECRET="${SECRET:-00112233445566778899aabbccddeeff}"
CLI_NS=av-rt
SRV_IP=10.81.0.1
CLI_IP=10.81.0.2
IFACE=avrts
HERE="$(cd "$(dirname "$0")" && pwd)"

cleanup() {
	"$AVI" down -i "$IFACE" >/dev/null 2>&1
	ip netns del "$CLI_NS" 2>/dev/null
	ip link del "$IFACE" 2>/dev/null
	[ -n "${DNS_PID:-}" ] && kill "$DNS_PID" 2>/dev/null
}
trap cleanup EXIT
cleanup

# Lab: server in the host netns, attacker/client in its own netns.
mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf
ip netns add "$CLI_NS"
ip link add "$IFACE" type veth peer name avrtc netns "$CLI_NS"
ip addr add "$SRV_IP/24" dev "$IFACE"
ip link set "$IFACE" up
ip -n "$CLI_NS" addr add "$CLI_IP/24" dev avrtc
ip -n "$CLI_NS" link set avrtc up
ip -n "$CLI_NS" link set lo up

# Minimal UDP responder that echoes each query as an answer.
cat >/tmp/av_rt_dns.py <<'PY'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((sys.argv[1], 53))
while True:
    d, a = s.recvfrom(2048)
    if len(d) >= 12: s.sendto(d[:2] + b'\x81\x80' + d[4:], a)
PY
python3 /tmp/av_rt_dns.py "$SRV_IP" &
DNS_PID=$!
sleep 1

# Same policy as the e2e test: proven per-source allowance is 10 x src_qps = 400 q/s.
cat >/tmp/av_rt.toml <<TOML
capacity_qps = 3000.0
proven_share = 0.5
unknown_share = 0.3
src_qps = 40.0
src_burst = 60.0
prefix_qps = 20000.0
prefix_burst = 40000.0
promote_qps = 100.0
promote_burst = 150.0
heavy_threshold = 400
promote_min = 2
promote_max = 300
strikes_ban = 100000
ban_secs = 10.0
proven_ttl_secs = 120.0
cost_any = 8
cost_do = 2
cost_big = 3
slip_k = 4
learn_in_calm = true
TOML

# Prints the counters that matter for one test as key=value.
counters() {
	"$AVI" stats --json | python3 -c 'import json,sys; d=json.load(sys.stdin); r=d["ingress"]; print(" ".join(f"{k}={r.get(k,0)}" for k in ("pass_t2","pass_t0","drop_source","drop_heavy","drop_pool","tx_slip","cookie_ok","cookie_stale","t2_unpinned")))'
}

bad=0
# Checks one condition over the numbers of the current test.
check() {
	if awk "BEGIN { exit !($2) }"; then
		echo "  ok    $1"
	else
		echo "  FAIL  $1 ($2)"
		bad=$((bad + 1))
	fi
}

# One proven source may use its rate for the whole run plus one burst.
limit=$((400 * (SECS + 1) + 600))
for mode in cookie-flood pinned-spoof stale-cookie; do
	"$AVI" down -i "$IFACE" >/dev/null 2>&1
	"$AVI" up -i "$IFACE" --mode guard --config /tmp/av_rt.toml --no-control >/dev/null || { echo "FAIL: datapath did not attach" >&2; exit 1; }
	"$AVI" cookie-secret "$SECRET" >/dev/null
	echo "== $mode (${PPS} pps for ${SECS}s)"
	out=$(ip netns exec "$CLI_NS" timeout 60 python3 -u "$HERE/attack.py" "$mode" --server "$SRV_IP" --secret "$SECRET" --pps "$PPS" --secs "$SECS")
	nums=$(counters)
	echo "$out"
	echo "COUNTERS mode=$mode $nums"
	unset flood_sent goodput pass_t2 cookie_ok cookie_stale t2_unpinned
	for kv in $out $nums; do
		case "$kv" in
		flood_sent=* | goodput=* | pass_t2=* | cookie_ok=* | cookie_stale=* | t2_unpinned=*) declare "$kv" ;;
		esac
	done
	check "attack traffic was sent" "${flood_sent:-0} > 0"
	case "$mode" in
	cookie-flood)
		check "a cookie holder stays within its own limit" "${pass_t2:-0} > 0 && ${pass_t2:-0} <= $limit"
		;;
	pinned-spoof)
		check "the real client is still answered" "${goodput:-0} >= 0.95"
		check "forged packets get no proven treatment" "${pass_t2:-1} <= ${cookie_ok:-0} && ${t2_unpinned:-0} >= 0.9 * ${flood_sent:-1}"
		;;
	stale-cookie)
		check "old cookies prove nothing" "${pass_t2:-1} == 0 && ${cookie_ok:-1} == 0"
		check "old cookies are recognised" "${cookie_stale:-0} >= 0.9 * ${flood_sent:-1}"
		;;
	esac
	echo
done
[ "$bad" -eq 0 ] || { echo "FAIL: $bad check(s) failed" >&2; exit 1; }
