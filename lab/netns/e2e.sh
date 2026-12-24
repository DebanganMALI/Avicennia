#!/usr/bin/env bash
# Single-host smoke test: one flood, one legitimate client. Needs root.
set -uo pipefail

# shellcheck source=/dev/null
. "$(dirname "$0")/net.sh"
trap lab_down EXIT
lab_up

cat >/tmp/av.toml <<TOML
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

echo "== attach Avicennia (GUARD) on $IFACE"
"$AVI" up -i "$IFACE" --mode guard --config /tmp/av.toml --no-control || fail "datapath did not attach"
echo

echo "== 1) legit prober alone, no attack (expect ~100%)"
ip netns exec "$CLI_NS" "$GEN" probe --server "$SRV_IP" --qps 100 --secs 4
echo

echo "== 2) single-source flood (20k pps) + legit prober, different source (expect legit still high)"
ip netns exec "$CLI_NS" "$GEN" run --server "$SRV_IP" --scenario single --pps 20000 --probe-qps 100 --secs 6 --seed 1 | tee /tmp/av_e2e.txt
grep -q '^RESULT' /tmp/av_e2e.txt || fail "generator printed no result"
awk -F'goodput=' '/^RESULT/ { split($2, v, " "); exit !(v[1] >= 0.95) }' /tmp/av_e2e.txt || fail "legitimate goodput under 95%"
echo

echo "== server counters"
"$AVI" stats || fail "cannot read counters"
heavy=$(counter drop_heavy)
[ "${heavy:-0}" -gt 0 ] || fail "flood was never filtered"
echo

echo "== 3) the flooding address slows down (expect it to be let back in)"
sleep 11
heavy=$(counter drop_heavy)
ip netns exec "$CLI_NS" "$GEN" run --server "$SRV_IP" --scenario single --pps 20 --probe-qps 10 --secs 3 --seed 1
[ "$(counter drop_heavy)" = "$heavy" ] || fail "old counts still block a quiet source"
echo
echo "== why the flooder vs a fresh IP"
"$AVI" why "$CLI_IP"
echo "== done"
