#!/usr/bin/env bash
# Runs every flood shape against the live controller and checks the legitimate client. Needs root.
set -uo pipefail

# shellcheck source=/dev/null
. "$(dirname "$0")/net.sh"
PPS="${PPS:-50000}"
SECS="${SECS:-8}"
QPS="${QPS:-100}"
read -r -a SHAPES <<<"${SHAPES:-single distributed pulse adaptive prefix-spoof water-torture}"
trap lab_down EXIT

# Shows whether the DNS server is stuck behind unanswered neighbours.
server_state() {
	echo "server: wait=$(cat "/proc/$DNS_PID/wchan") unresolved=$(ip neigh show dev "$IFACE" | grep -c INCOMPLETE)"
	ip neigh show "$CLI_IP" dev "$IFACE"
	ss -uanm "src $SRV_IP and sport = :53"
}

bad=0
printf '%-14s %9s %9s %8s %8s  %s\n' flood sent answered success p99_us result
for shape in "${SHAPES[@]}"; do
	# A fresh lab each time, so one flood cannot affect the next.
	lab_up
	"$AVI" up -i "$IFACE" --config configs/avicennia.toml --seconds $((SECS + 4)) >/tmp/av_ctl.txt 2>&1 &
	ctl=$!
	sleep 1
	"$AVI" stats >/dev/null 2>&1 || { cat /tmp/av_ctl.txt; fail "datapath did not attach"; }
	(sleep $((SECS / 2)) && server_state >/tmp/av_state.txt 2>&1) &
	out=$(ip netns exec "$CLI_NS" "$GEN" run --server "$SRV_IP" --scenario "$shape" --pps "$PPS" --probe-qps "$QPS" --secs "$SECS" --seed 1)
	wait "$ctl"
	# Pass needs 95% success and at least half the queries a healthy server would answer.
	awk -v shape="$shape" -v want=$((QPS * (SECS - 1) / 2)) '
		{ for (i = 1; i <= NF; i++) { split($i, kv, "="); v[kv[1]] = kv[2] } }
		END {
			ok = v["goodput"] >= 0.95 && v["probe_ok"] >= want
			printf "%-14s %9d %9d %8.3f %8d  %s\n", shape, v["flood_sent"], v["probe_ok"], v["goodput"], v["p99_us"], ok ? "ok" : "FAIL"
			exit !ok
		}' <<<"$out" || {
		bad=$((bad + 1))
		"$AVI" stats
		grep '^mode' /tmp/av_ctl.txt
		cat /tmp/av_state.txt
	}
done
[ "$bad" -eq 0 ] || fail "$bad flood shape(s) hurt the legitimate client"
