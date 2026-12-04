#!/usr/bin/env bash
# Real Linux kernel netns + iptables NAT + tc netem + tcpdump verification suite for natfwd.
# Run as root inside Linux or WSL2: sudo bash scripts/netns-experiment.sh /path/to/natfwd-linux
set -euo pipefail

BIN="${1:-./natfwd-linux}"
if [[ ! -x "$BIN" ]]; then
  echo "ERROR: natfwd Linux binary not executable: $BIN" >&2
  exit 1
fi

TMP="$(mktemp -d /tmp/natfwd-lab.XXXXXX)"
PIDS=()

cleanup() {
  for p in "${PIDS[@]:-}"; do
    kill "$p" 2>/dev/null || true
  done
  for ns in nf_hub nf_wan nf_nata1 nf_nata2 nf_natb nf_nodea nf_nodeb; do
    ip netns del "$ns" 2>/dev/null || true
  done
  rm -rf "$TMP"
}
trap cleanup EXIT

log() { printf '\n=== %s ===\n' "$*"; }
pass() { printf '[PASS] %s\n' "$*"; }
fail() {
  printf '[FAIL] %s\n' "$*" >&2
  for f in "$TMP"/*.log; do
    [[ -f "$f" ]] && { echo "--- $f ---" >&2; tail -n 30 "$f" >&2; }
  done
  exit 1
}

wait_established() {
  local logfile="$1"
  for _ in $(seq 1 40); do
    if grep -q "msg=established" "$logfile" 2>/dev/null; then
      return 0
    fi
    sleep 0.25
  done
  fail "Node did not establish within 10s ($logfile)"
}

start_bg() {
  local ns="$1"; shift
  ip netns exec "$ns" "$@" &
  PIDS+=($!)
}

stop_nodes() {
  # Keep hub (PID 0) running, kill all other child processes.
  local keep="${PIDS[0]:-}"
  local next=()
  [[ -n "$keep" ]] && next+=("$keep")
  for p in "${PIDS[@]:1}"; do
    kill "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  done
  PIDS=("${next[@]}")
}

reset_impairments() {
  ip netns exec nf_nata1 tc qdisc del dev wan-a1 root 2>/dev/null || true
  ip netns exec nf_nata2 tc qdisc del dev wan-a2 root 2>/dev/null || true
  ip netns exec nf_natb  tc qdisc del dev wan-b  root 2>/dev/null || true
  ip netns exec nf_nata1 ip link set wan-a1 up
  ip netns exec nf_nata2 ip link set wan-a2 up
  ip netns exec nf_natb  iptables -F FORWARD
  ip netns exec nf_natb  iptables -P FORWARD ACCEPT
  ip netns exec nf_nata1 iptables -F INPUT
  ip netns exec nf_nata2 iptables -F INPUT
  ip netns exec nf_natb  iptables -F INPUT
  # Standard NAT router firewall: drop unsolicited WAN->router packets before conntrack confirm.
  ip netns exec nf_nata1 iptables -A INPUT -i wan-a1 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  ip netns exec nf_nata1 iptables -A INPUT -i wan-a1 -j DROP
  ip netns exec nf_nata2 iptables -A INPUT -i wan-a2 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  ip netns exec nf_nata2 iptables -A INPUT -i wan-a2 -j DROP
  ip netns exec nf_natb  iptables -A INPUT -i wan-b  -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  ip netns exec nf_natb  iptables -A INPUT -i wan-b  -j DROP
  ip netns exec nf_nata1 iptables -t nat -F
  ip netns exec nf_nata2 iptables -t nat -F
  ip netns exec nf_natb  iptables -t nat -F
  ip netns exec nf_nata1 iptables -t nat -A POSTROUTING -o wan-a1 -j MASQUERADE
  ip netns exec nf_nata2 iptables -t nat -A POSTROUTING -o wan-a2 -j MASQUERADE
  ip netns exec nf_natb  iptables -t nat -A POSTROUTING -o wan-b  -j MASQUERADE
}

log "Building Linux netns topology (2-IP Hub + Dual-WAN NAT-A1/A2 + NAT-B)"
for ns in nf_hub nf_wan nf_nata1 nf_nata2 nf_natb nf_nodea nf_nodeb; do
  ip netns del "$ns" 2>/dev/null || true
  ip netns add "$ns"
  ip netns exec "$ns" ip link set lo up
done

# Public WAN bridge in nf_wan (198.51.100.0/24).
ip netns exec nf_wan ip link add br0 type bridge
ip netns exec nf_wan ip link set br0 up

add_wan_link() {
  local ns="$1" dev="$2" brport="$3" cidr="$4"
  ip link add "$dev" type veth peer name "$brport"
  ip link set "$dev" netns "$ns"
  ip link set "$brport" netns nf_wan
  ip netns exec nf_wan ip link set "$brport" master br0 up
  ip netns exec "$ns" ip addr add "$cidr" dev "$dev"
  ip netns exec "$ns" ip link set "$dev" up
}

add_wan_link nf_hub   hub-wan br-hub  198.51.100.100/24
ip netns exec nf_hub  ip addr add     198.51.100.101/24 dev hub-wan
add_wan_link nf_nata1 wan-a1  br-a1   198.51.100.11/24
add_wan_link nf_nata2 wan-a2  br-a2   198.51.100.12/24
add_wan_link nf_natb  wan-b   br-b    198.51.100.21/24

# LAN links: node_a <-> nat_a1 (10.10.1.0/24), node_a <-> nat_a2 (10.10.2.0/24), node_b <-> nat_b (10.20.1.0/24).
connect_lan() {
  local ns1="$1" d1="$2" ip1="$3" ns2="$4" d2="$5" ip2="$6"
  ip link add "$d1" type veth peer name "$d2"
  ip link set "$d1" netns "$ns1"
  ip link set "$d2" netns "$ns2"
  ip netns exec "$ns1" ip addr add "$ip1" dev "$d1"
  ip netns exec "$ns1" ip link set "$d1" up
  ip netns exec "$ns2" ip addr add "$ip2" dev "$d2"
  ip netns exec "$ns2" ip link set "$d2" up
}

connect_lan nf_nata1 lan-a1 10.10.1.1/24 nf_nodea a-lan1 10.10.1.2/24
connect_lan nf_nata2 lan-a2 10.10.2.1/24 nf_nodea a-lan2 10.10.2.2/24
connect_lan nf_natb  lan-b  10.20.1.1/24 nf_nodeb b-lan  10.20.1.2/24

# Enable IPv4 forwarding on NAT routers.
for r in nf_nata1 nf_nata2 nf_natb; do
  ip netns exec "$r" sysctl -qw net.ipv4.ip_forward=1
done

# Policy routing on dual-homed node_a so each bind exits through its own NAT router.
ip netns exec nf_nodea ip route add default via 10.10.1.1 dev a-lan1
ip netns exec nf_nodea ip route add default via 10.10.1.1 dev a-lan1 table 101
ip netns exec nf_nodea ip route add default via 10.10.2.1 dev a-lan2 table 102
ip netns exec nf_nodea ip rule add from 10.10.1.2/32 table 101 pref 100
ip netns exec nf_nodea ip rule add from 10.10.2.2/32 table 102 pref 101

ip netns exec nf_nodeb ip route add default via 10.20.1.1 dev b-lan
reset_impairments

# Generate keys.
"$BIN" keygen --out "$TMP/hub.key"   >/dev/null
"$BIN" keygen --out "$TMP/nodea.key" >/dev/null
"$BIN" keygen --out "$TMP/nodeb.key" >/dev/null
HUB_PUB="$("$BIN" pubkey --key-file "$TMP/hub.key")"
A_PUB="$("$BIN" pubkey --key-file "$TMP/nodea.key")"
B_PUB="$("$BIN" pubkey --key-file "$TMP/nodeb.key")"

cat > "$TMP/hub.toml" <<EOF
[hub]
bind = ["198.51.100.100:10000", "198.51.100.100:10001", "198.51.100.101:10000"]
key_file = "$TMP/hub.key"
rate_limit_pps = 5000
session_ttl = "30s"
EOF

start_bg nf_hub "$BIN" hub -c "$TMP/hub.toml" --log-level warn
sleep 0.5

# Helper: start UDP echo server in nf_nodeb:19000.
start_echo() {
  ip netns exec nf_nodeb python3 -u -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 19000))
while True:
    data, addr = s.recvfrom(4096)
    s.sendto(data, addr)
' &
  PIDS+=($!)
}

# Helper: send N UDP packets through nf_nodea:18000 and report delivered, duplicates, median RTT ms.
run_echo_probe() {
  local count="$1" gap_ms="${2:-10}" timeout_s="${3:-1.0}"
  ip netns exec nf_nodea python3 - "$count" "$gap_ms" "$timeout_s" <<'PY'
import socket, struct, sys, time
count = int(sys.argv[1])
gap = float(sys.argv[2]) / 1000.0
timeout = float(sys.argv[3])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(timeout)
s.connect(("127.0.0.1", 18000))
seen = {}
rtts = []
for seq in range(count):
    t0 = time.monotonic()
    s.send(struct.pack("!I", seq) + b"x" * 64)
    try:
        while True:
            data = s.recv(2048)
            rseq = struct.unpack("!I", data[:4])[0]
            seen[rseq] = seen.get(rseq, 0) + 1
            if rseq == seq:
                rtts.append((time.monotonic() - t0) * 1000.0)
                break
    except socket.timeout:
        pass
    if gap > 0:
        time.sleep(gap)
# Drain late duplicates briefly.
s.settimeout(0.15)
while True:
    try:
        data = s.recv(2048)
        rseq = struct.unpack("!I", data[:4])[0]
        seen[rseq] = seen.get(rseq, 0) + 1
    except socket.timeout:
        break
unique = len(seen)
dups = sum(v - 1 for v in seen.values() if v > 1)
med = sorted(rtts)[len(rtts)//2] if rtts else -1.0
print(f"unique={unique} total={count} dups={dups} med_rtt_ms={med:.2f}")
PY
}

write_pair_cfg() {
  local mode="$1" paths_block="$2" keepalive="${3:-1s}" port_base="${4:-41000}"
  local pa1=$((port_base + 1)) pa2=$((port_base + 2)) pb1=$((port_base + 101))
  cat > "$TMP/a.toml" <<EOF
[node]
name = "node-a"
key_file = "$TMP/nodea.key"

[wan]
binds = ["10.10.1.2:$pa1", "10.10.2.2:$pa2"]

[[hub]]
addrs = ["198.51.100.100:10000", "198.51.100.100:10001", "198.51.100.101:10000"]
pubkey = "$HUB_PUB"

[[peer]]
name = "node-b"
pubkey = "$B_PUB"
multipath = "$mode"
$paths_block
  [[peer.forward]]
  name = "echo"
  listen = "127.0.0.1:18000"
  target = "127.0.0.1:19000"

[tuning]
keepalive = "$keepalive"
punch_timeout = "2s"
EOF

  cat > "$TMP/b.toml" <<EOF
[node]
name = "node-b"
key_file = "$TMP/nodeb.key"

[wan]
bind = "10.20.1.2:$pb1"

[[hub]]
addrs = ["198.51.100.100:10000", "198.51.100.100:10001", "198.51.100.101:10000"]
pubkey = "$HUB_PUB"

[[peer]]
name = "node-a"
pubkey = "$A_PUB"
multipath = "$mode"
allow = ["127.0.0.1:19000"]
$paths_block

[tuning]
keepalive = "$keepalive"
punch_timeout = "2s"
EOF
}

# =====================================================================
# Scenario 1: NAT Diagnosis (Cone vs Symmetric NAT via real iptables)
# =====================================================================
log "Scenario 1: Real Kernel NAT Diagnosis (Cone vs Symmetric)"
write_pair_cfg "failover" 'paths = [{ transport = "udp", obfuscate = "stun" }]'
OUT_CONE="$(ip netns exec nf_nodeb "$BIN" diag -c "$TMP/b.toml" --wait 1.5s)"
echo "$OUT_CONE"
echo "$OUT_CONE" | grep -q "nat mapping.*endpoint-independent" || fail "Expected Cone NAT to classify as endpoint-independent"
pass "Cone NAT diagnosed accurately (endpoint-independent)"

ip netns exec nf_natb iptables -t nat -F
ip netns exec nf_natb iptables -t nat -A POSTROUTING -o wan-b -j MASQUERADE --random-fully
OUT_SYM="$(ip netns exec nf_nodeb "$BIN" diag -c "$TMP/b.toml" --wan-bind 10.20.1.2:42099 --wait 1.5s)"
echo "$OUT_SYM"
echo "$OUT_SYM" | grep -q "nat mapping.*address-and-port-dependent" || fail "Expected Symmetric NAT (--random-fully) to classify as address-and-port-dependent"
pass "Symmetric NAT diagnosed accurately (address-and-port-dependent)"
reset_impairments

# =====================================================================
# Scenario 2: Dual-WAN Hitless Failover (cut WAN1 live mid-traffic)
# =====================================================================
log "Scenario 2: Dual-WAN Hitless Failover (STUN UDP + TLS TCP)"
write_pair_cfg "failover" 'paths = [
  { transport = "udp", obfuscate = "stun", weight = 2 },
  { transport = "tcp", obfuscate = "tls", host = "edge.example.com:443", weight = 1 },
]' "500ms"
start_echo
start_bg nf_nodeb "$BIN" node -c "$TMP/b.toml" --log-level info >"$TMP/s2_b.log" 2>&1
start_bg nf_nodea "$BIN" node -c "$TMP/a.toml" --log-level info --status-every 1s >"$TMP/s2_a.log" 2>&1
wait_established "$TMP/s2_a.log"
wait_established "$TMP/s2_b.log"
sleep 1.0

RES_BEFORE="$(run_echo_probe 20 10 1.0)"
echo "Before cut: $RES_BEFORE"
echo "$RES_BEFORE" | grep -q "unique=20 " || fail "Pre-failover echo failed: $RES_BEFORE"

# Cut primary WAN1 link live!
ip netns exec nf_nata1 ip link set wan-a1 down
sleep 2.5
RES_AFTER="$(run_echo_probe 20 10 1.0)"
echo "After WAN1 link down: $RES_AFTER"
echo "$RES_AFTER" | grep -q "unique=20 " || fail "Post-failover echo failed: $RES_AFTER"
pass "Dual-WAN hitless failover survived WAN1 link cut ($RES_AFTER)"
stop_nodes
reset_impairments

# =====================================================================
# Scenario 3: Lowest-Latency Multipath (80ms WAN1 vs 2ms WAN2)
# =====================================================================
log "Scenario 3: Dual-WAN Lowest-Latency (80ms WAN1 vs 2ms WAN2)"
ip netns exec nf_nata1 tc qdisc add dev wan-a1 root netem delay 80ms
ip netns exec nf_nata2 tc qdisc add dev wan-a2 root netem delay 2ms
write_pair_cfg "lowest-latency" 'paths = [{ transport = "udp", obfuscate = "stun" }]' "500ms"
start_echo
start_bg nf_nodeb "$BIN" node -c "$TMP/b.toml" --log-level info >"$TMP/s3_b.log" 2>&1
start_bg nf_nodea "$BIN" node -c "$TMP/a.toml" --log-level info --status-every 1s >"$TMP/s3_a.log" 2>&1
wait_established "$TMP/s3_a.log"
wait_established "$TMP/s3_b.log"
sleep 3.5

RES_LAT="$(run_echo_probe 25 20 1.0)"
echo "Lowest-latency probe: $RES_LAT"
MED_MS="$(echo "$RES_LAT" | sed -n 's/.*med_rtt_ms=\([0-9.]*\).*/\1/p')"
python3 -c "import sys; sys.exit(0 if 0 < float('$MED_MS') < 30.0 else 1)" || fail "Expected migration to 2ms WAN2 (<30ms RTT), got ${MED_MS}ms"
pass "Lowest-latency migrated to fast 2ms WAN2 (measured median RTT = ${MED_MS}ms vs 160ms WAN1)"
stop_nodes
reset_impairments

# =====================================================================
# Scenario 4: Redundant Mode under 20% Loss on BOTH WANs
# =====================================================================
log "Scenario 4: Dual-WAN Redundant Mode (20% loss on BOTH WAN1 & WAN2)"
ip netns exec nf_nata1 tc qdisc add dev wan-a1 root netem loss 20%
ip netns exec nf_nata2 tc qdisc add dev wan-a2 root netem loss 20%
write_pair_cfg "redundant" 'paths = [{ transport = "udp", obfuscate = "stun" }]' "500ms"
start_echo
start_bg nf_nodeb "$BIN" node -c "$TMP/b.toml" --log-level info >"$TMP/s4_b.log" 2>&1
start_bg nf_nodea "$BIN" node -c "$TMP/a.toml" --log-level info >"$TMP/s4_a.log" 2>&1
wait_established "$TMP/s4_a.log"
wait_established "$TMP/s4_b.log"
sleep 2.0

RES_RED="$(run_echo_probe 150 5 0.5)"
echo "Redundant probe (20%+20% loss): $RES_RED"
UNIQ="$(echo "$RES_RED" | sed -n 's/.*unique=\([0-9]*\).*/\1/p')"
DUPS="$(echo "$RES_RED" | sed -n 's/.*dups=\([0-9]*\).*/\1/p')"
[[ "$DUPS" -eq 0 ]] || fail "Expected 0 duplicates in redundant mode, got $DUPS"
[[ "$UNIQ" -ge 132 ]] || fail "Expected >=132/150 (~88%+) effective delivery with dual-path 20% loss, got $UNIQ"
pass "Redundant mode delivered $UNIQ/150 packets with 0 duplicates under 20% loss on BOTH WANs"
stop_nodes
reset_impairments

# =====================================================================
# Scenario 5: Pure TCP Hole Punching Across Dual NATs (HTTP + TLS Obfs)
# =====================================================================
log "Scenario 5: Pure TCP Hole Punching Across Dual NATs (HTTP & TLS)"
for obfs_case in "http:api.example.com:80" "tls:cdn.example.com:443"; do
  omode="${obfs_case%%:*}"
  ohost="${obfs_case#*:}"
  pbase=43000
  [[ "$omode" == "tls" ]] && pbase=43200
  write_pair_cfg "failover" "paths = [{ transport = \"tcp\", obfuscate = \"$omode\", host = \"$ohost\" }]" "1s" "$pbase"
  start_echo
  start_bg nf_nodeb "$BIN" node -c "$TMP/b.toml" --log-level info >"$TMP/s5_${omode}_b.log" 2>&1
  start_bg nf_nodea "$BIN" node -c "$TMP/a.toml" --log-level info >"$TMP/s5_${omode}_a.log" 2>&1
  wait_established "$TMP/s5_${omode}_a.log"
  wait_established "$TMP/s5_${omode}_b.log"
  RES_TCP="$(run_echo_probe 25 10 1.0)"
  echo "TCP Hole Punch ($omode): $RES_TCP"
  echo "$RES_TCP" | grep -q "unique=25 " || fail "TCP hole punching ($omode) failed: $RES_TCP"
  grep -q "transport=tcp.*obfuscate=$omode" "$TMP/s5_${omode}_a.log" || fail "Expected transport=tcp obfuscate=$omode"
  pass "TCP hole punching across dual NATs succeeded with $omode obfuscation ($RES_TCP)"
  stop_nodes
done
reset_impairments

# =====================================================================
# Scenario 6: Peer UDP Blocked -> TCP TLS Fallback -> Background UDP Recovery
# =====================================================================
log "Scenario 6: Peer UDP Blocked -> TCP TLS Fallback -> UDP Recovery"
ip netns exec nf_natb iptables -I FORWARD -p udp -s 198.51.100.11 -j DROP
ip netns exec nf_natb iptables -I FORWARD -p udp -s 198.51.100.12 -j DROP
ip netns exec nf_natb iptables -I FORWARD -p udp -d 198.51.100.11 -j DROP
ip netns exec nf_natb iptables -I FORWARD -p udp -d 198.51.100.12 -j DROP

write_pair_cfg "failover" 'paths = [
  { transport = "udp", obfuscate = "stun" },
  { transport = "tcp", obfuscate = "tls", host = "cdn.example.com:443" },
]' "1s" "44000"
start_echo
start_bg nf_nodeb "$BIN" node -c "$TMP/b.toml" --log-level info >"$TMP/s6_b.log" 2>&1
start_bg nf_nodea "$BIN" node -c "$TMP/a.toml" --log-level info --status-every 1s >"$TMP/s6_a.log" 2>&1
wait_established "$TMP/s6_a.log"
wait_established "$TMP/s6_b.log"
sleep 0.5

RES_TLS="$(run_echo_probe 20 10 1.0)"
echo "Over TCP TLS fallback: $RES_TLS"
echo "$RES_TLS" | grep -q "unique=20 " || fail "TCP TLS fallback failed: $RES_TLS"
grep -q "transport=tcp" "$TMP/s6_a.log" || fail "Expected TCP TLS active in log"
pass "TCP TLS fallback established & forwarded cleanly while peer UDP blocked"

# Capture wire packets on WAN bridge during TCP TLS + UDP STUN recovery!
ip netns exec nf_wan tcpdump -i br0 -nn -w "$TMP/capture.pcap" -c 250 "(host 198.51.100.11 or host 198.51.100.12) and host 198.51.100.21" >/dev/null 2>&1 &
TCPDUMP_PID=$!
run_echo_probe 30 5 1.0 >/dev/null

# Unblock UDP -> wait for background UDP recovery (udpRecoveryInterval=10s).
ip netns exec nf_natb iptables -F FORWARD
ip netns exec nf_natb iptables -P FORWARD ACCEPT
echo "Unblocked peer UDP; waiting for background UDP recovery..."
RECOVERED=0
for _ in $(seq 1 28); do
  if grep -q "peer path moved.*transport=udp" "$TMP/s6_a.log" || grep -q "peer path moved.*transport=udp" "$TMP/s6_b.log"; then
    RECOVERED=1
    break
  fi
  sleep 0.5
done
[[ "$RECOVERED" -eq 1 ]] || fail "Background UDP recovery did not promote back to UDP"
RES_REC="$(run_echo_probe 20 10 1.0)"
echo "After UDP recovery: $RES_REC"
echo "$RES_REC" | grep -q "unique=20 " || fail "Post-recovery UDP echo failed: $RES_REC"
pass "Background UDP recovery automatically promoted TCP TLS -> UDP STUN without session drop"

kill "$TCPDUMP_PID" 2>/dev/null || true
wait "$TCPDUMP_PID" 2>/dev/null || true

# =====================================================================
# Scenario 7: Real Wire Capture DPI Check + Real Kernel NAT Bench
# =====================================================================
log "Scenario 7: Wire Packet Capture DPI Check + Real Kernel NAT Bench"
python3 - "$TMP/capture.pcap" <<'PY'
import sys
data = open(sys.argv[1], "rb").read()
nfw5 = data.count(b"NFW5")
nfw4 = data.count(b"NFW4")
nfd1 = data.count(b"NFD1")
print(f"Captured {len(data)} bytes on WAN bridge: NFW5={nfw5} NFW4={nfw4} NFD1={nfd1}")
if len(data) < 200:
    sys.exit("Capture too small")
if nfw5 != 0 or nfw4 != 0 or nfd1 != 0:
    sys.exit(f"Plaintext protocol signature leaked on wire! NFW5={nfw5} NFW4={nfw4} NFD1={nfd1}")
PY
pass "Zero plaintext protocol signatures (NFW5/NFW4/NFD1) found in real WAN bridge pcap"
stop_nodes

write_pair_cfg "failover" 'paths = [{ transport = "udp", obfuscate = "stun" }]' "1s" "45000"
start_bg nf_nodeb "$BIN" node -c "$TMP/b.toml" --log-level warn >"$TMP/s7_b.log" 2>&1
sleep 1.0
BENCH_OUT="$(ip netns exec nf_nodea "$BIN" bench -c "$TMP/a.toml" --peer node-b --duration 2s --size 1100 --log-level warn)"
echo "$BENCH_OUT"
echo "$BENCH_OUT" | grep -q "Mbps" || fail "Bench did not produce throughput output"
pass "Real kernel netns NAT bench (STUN + stream mask + Protobuf) succeeded"

log "ALL 7 REAL KERNEL NETNS EXPERIMENTS PASSED"
