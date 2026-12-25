#!/usr/bin/env bash
# Shared lab network: server in the host netns, client in its own. Sourced by the live tests.

AVI="${AVI:-target/release/avi}"
GEN="${GEN:-target/release/avi-gen}"
CLI_NS=av-cli
SRV_IP=10.80.0.1
CLI_IP=10.80.0.2
IFACE=avveths

fail() {
	echo "FAIL: $*" >&2
	exit 1
}

# Prints one ingress counter.
counter() {
	"$AVI" stats --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["ingress"][sys.argv[1]])' "$1"
}

lab_down() {
	"$AVI" down -i "$IFACE" >/dev/null 2>&1
	ip netns del "$CLI_NS" 2>/dev/null
	ip link del "$IFACE" 2>/dev/null
	[ -z "${DNS_PID:-}" ] || kill "$DNS_PID" 2>/dev/null
}

lab_up() {
	lab_down
	mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf
	ip netns add "$CLI_NS" || fail "cannot create a network namespace"
	ip link add "$IFACE" type veth peer name avvethc netns "$CLI_NS"
	ip addr add "$SRV_IP/24" dev "$IFACE"
	ip link set "$IFACE" up
	ip -n "$CLI_NS" addr add "$CLI_IP/24" dev avvethc
	ip -n "$CLI_NS" link set avvethc up
	ip -n "$CLI_NS" link set lo up
	# Replies to spoofed sources go back into the lab, never to the real network.
	for net in 198.18.0.0/15 198.51.100.0/24; do
		ip route add "$net" via "$CLI_IP" dev "$IFACE" || fail "cannot contain spoofed replies"
	done

	# Tiny DNS responder: answers every UDP and TCP query.
	cat >/tmp/av_dns.py <<'PY'
import socket, sys, struct, select
ip = sys.argv[1]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((ip, 53))
t = socket.socket(socket.AF_INET, socket.SOCK_STREAM); t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); t.bind((ip, 53)); t.listen(32); t.setblocking(False)
def answer(q): return q[:2] + b'\x81\x80' + q[4:6] + q[4:6] + b'\x00\x00\x00\x00' + q[12:]
while True:
    r,_,_ = select.select([s,t],[],[],1.0)
    for sock in r:
        if sock is s:
            d,a = s.recvfrom(2048)
            if len(d) >= 12: s.sendto(answer(d), a)
        else:
            try:
                c,_ = t.accept(); c.settimeout(1); h = c.recv(2)
                if len(h)==2:
                    q = c.recv(struct.unpack('!H',h)[0]); r2 = answer(q)
                    c.sendall(struct.pack('!H',len(r2)) + r2)
                c.close()
            except Exception: pass
PY
	python3 /tmp/av_dns.py "$SRV_IP" &
	DNS_PID=$!
	sleep 1
	kill -0 "$DNS_PID" 2>/dev/null || fail "test DNS server did not start"
}
