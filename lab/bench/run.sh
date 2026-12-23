#!/usr/bin/env bash
# Runs every baseline against every scenario, driving the generator VM over SSH.
set -uo pipefail

IFACE="${IFACE:-eth1}"
GEN_HOST="${GEN_HOST:-kali@kali.mshome.net}"
SERVER_IP="${SERVER_IP:-10.53.0.10}"
GEN_BIN="${GEN_BIN:-/home/kali/avicennia-local/target/release/avi-gen}"
AVI="${AVI:-sudo ./target/release/avi}"
PPS="${PPS:-200000}"
SECS="${SECS:-20}"
PROBE_QPS="${PROBE_QPS:-200}"
OUT="${OUT:-results/raw}"
REPEATS="${REPEATS:-3}"
# Subset example: SCENARIOS="adaptive"; IPv6: SERVER_IP=fd53::10
read -r -a SCENARIOS <<< "${SCENARIOS:-single distributed pulse adaptive prefix-spoof water-torture}"
mkdir -p "$OUT"
echo "avicennia bench: scenarios=[${SCENARIOS[*]}] repeats=$REPEATS secs=$SECS gen=$GEN_HOST"

# Preflight: stop if the generator cannot send.
# shellcheck disable=SC2029
pre=$(ssh "$GEN_HOST" "$GEN_BIN run --server $SERVER_IP --scenario single --pps 1000 --probe-qps 10 --secs 2" 2>&1)
if ! grep -q 'flood_sent=[1-9]' <<< "$pre"; then
    echo "PREFLIGHT FAILED: the generator on $GEN_HOST sent no flood packets."
    echo "$pre" | tail -3
    echo "Fix on the Kali VM:  sudo setcap cap_net_raw+ep $GEN_BIN"
    exit 1
fi
echo "preflight ok: $(grep -o 'flood_sent=[0-9]*' <<< "$pre")"

# Whole-host CPU busy% and softirq% between two /proc/stat "cpu" lines (softirq is where XDP/netfilter work lands).
cpu_snap() { head -1 /proc/stat; }
cpu_pct() {
    awk -v a="$1" -v b="$2" -v n="$(nproc)" 'BEGIN {
        split(a, x, " "); split(b, y, " "); t = 0; idle = 0
        for (i = 2; i <= 9; i++) t += y[i] - x[i]
        idle = (y[5] - x[5]) + (y[6] - x[6])
        if (t <= 0) t = 1
        printf "cpu_busy_pct=%.1f softirq_pct=%.1f ncpu=%d\n", 100 * (t - idle) / t, 100 * (y[8] - x[8]) / t, n
    }'
}

# One (baseline, scenario): sets up the filter, runs the gen, saves the RESULT line + stats.
run_one() {
    local baseline="$1" scenario="$2"
    echo ">>> $baseline / $scenario"
    local total=$(( REPEATS * (SECS + 4) + 8 ))
    case "$baseline" in
        none)            bash lab/nft/down.sh >/dev/null; $AVI down -i "$IFACE" >/dev/null 2>&1 ;;
        nftables)        $AVI down -i "$IFACE" >/dev/null 2>&1; bash lab/nft/prerouting.sh >/dev/null ;;
        nftables-netdev) $AVI down -i "$IFACE" >/dev/null 2>&1; bash lab/nft/netdev.sh "$IFACE" >/dev/null ;;
        fixed-xdp)       bash lab/nft/down.sh >/dev/null; $AVI up -i "$IFACE" --algo fixed --mode guard --config configs/avicennia.toml --no-control >/dev/null ;;
        avicennia)        bash lab/nft/down.sh >/dev/null
                         $AVI up -i "$IFACE" --algo avicennia --mode guard --config configs/avicennia.toml --seconds "$total" \
                             > "$OUT/${baseline}-${scenario}-ctl.log" 2>&1 & ;;
    esac
    sleep 1
    # Repeat each combination so the report can take a stable median.
    for k in $(seq 1 "$REPEATS"); do
        local ca cb
        ca=$(cpu_snap)
        # shellcheck disable=SC2029
        ssh "$GEN_HOST" "$GEN_BIN run --server $SERVER_IP --scenario $scenario --pps $PPS --probe-qps $PROBE_QPS --secs $SECS --seed $k" \
            > "$OUT/${baseline}-${scenario}-r${k}.txt" 2>/dev/null
        cb=$(cpu_snap)
        # Target-side CPU cost of this run, kept beside the RESULT file for lab/bench/cpu-table.sh.
        cpu_pct "$ca" "$cb" > "$OUT/${baseline}-${scenario}-r${k}.cpu"
        grep RESULT "$OUT/${baseline}-${scenario}-r${k}.txt" || echo "  (no RESULT on run $k; check gen host)"
    done
    if [[ "$baseline" == fixed-xdp || "$baseline" == avicennia ]]; then
        $AVI stats --json > "$OUT/${baseline}-${scenario}.json" 2>/dev/null
    fi
    $AVI down -i "$IFACE" >/dev/null 2>&1
    wait 2>/dev/null
    bash lab/nft/down.sh >/dev/null
}

for scenario in "${SCENARIOS[@]}"; do
    for baseline in ${BASELINES:-none nftables nftables-netdev fixed-xdp avicennia}; do
        run_one "$baseline" "$scenario"
    done
done
echo "raw results in $OUT; now: ./target/release/avi-bench $OUT -o results && bash lab/bench/cpu-table.sh $OUT > results/cpu.md"
