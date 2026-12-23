#!/usr/bin/env bash
# Builds a Markdown table of median target CPU busy% and softirq% per (scenario, baseline) from run.sh's .cpu files.
set -euo pipefail
RAW="${1:-results/raw}"
echo "# Target CPU cost under attack (median of repeats)"
echo
echo "| Scenario | Baseline | CPU busy % | softirq % | Runs |"
echo "|---|---|---:|---:|---:|"
for f in "$RAW"/*-r*.cpu; do
    [ -e "$f" ] || continue
    stem=$(basename "$f" .cpu); stem=${stem%-r*}
    for b in nftables-netdev nftables fixed-xdp avicennia none; do
        if [[ "$stem" == "$b"-* ]]; then echo "${stem#"$b"-} $b $(grep -o 'cpu_busy_pct=[0-9.]*' "$f" | cut -d= -f2) $(grep -o 'softirq_pct=[0-9.]*' "$f" | cut -d= -f2)"; break; fi
    done
done | sort | awk '
    function med(s,   a, n, i, j, t) { n = split(s, a, " "); for (i = 1; i <= n; i++) for (j = i + 1; j <= n; j++) if (a[j] + 0 < a[i] + 0) { t = a[i]; a[i] = a[j]; a[j] = t }
        return (n % 2) ? a[(n + 1) / 2] : (a[n / 2] + a[n / 2 + 1]) / 2 }
    { k = $1 " | " $2; busy[k] = busy[k] " " $3; soft[k] = soft[k] " " $4; cnt[k]++; if (!(k in seen)) { seen[k] = 1; order[++m] = k } }
    END { for (i = 1; i <= m; i++) { k = order[i]; printf "| %s | %.1f | %.1f | %d |\n", k, med(busy[k]), med(soft[k]), cnt[k] } }'
