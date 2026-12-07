#!/usr/bin/env bash
# Load the eBPF agent on this machine's kernel and check what it claims:
# connect() and UDP sends are captured, named after the process that made
# them, and repeated UDP sends are reported once. Shared by the x86_64 and
# arm64 jobs in .github/workflows/ebpf-agent.yml so both run the same checks.
#
#   scripts/ebpf-smoke.sh <path to legionr-bpf>     # needs sudo and curl, python3
set -euo pipefail
BIN="$(realpath "${1:?usage: scripts/ebpf-smoke.sh <legionr-bpf binary>}")"
[ -x "$BIN" ] || { echo "not executable: $BIN" >&2; exit 2; }
LOG="$(mktemp -d)"
echo "kernel: $(uname -sr) $(uname -m)"

# connect(): one connection, by curl, to a literal TEST-NET address. Not a
# name: block mode answers REFUSED for names off the allowlist, so a lookup
# would stop curl before connect(). The firewall dropping the packet does not
# stop the syscall the agent traces, and a hard-coded IP is the case the agent
# exists to catch.
# The shell (not root) owns the logs, so reading them needs no sudo.
# shellcheck disable=SC2024
sudo timeout 5 "$BIN" > "$LOG/connect.log" 2> "$LOG/connect.err" &
sleep 1
curl -sS -o /dev/null --max-time 2 http://192.0.2.1/ || true
sleep 1
wait || true
echo "=== captured ==="; head -20 "$LOG/connect.log" || true
echo "=== stderr ==="; head -20 "$LOG/connect.err" || true
# Assert the comm field is populated, not just that a line appeared. comm may
# contain spaces (".NET TP Worker"), so the field is "rest of line, non-empty".
grep -qE '^LEGIONC [0-9a-fA-F.:]+ [0-9]+ [0-9]+ .+$' "$LOG/connect.log" || {
  echo "FAIL: no capture line with all five fields populated (see stderr above)"; exit 1; }
echo "PASS: captured a connection with a named process"
grep -qE '^LEGIONC [0-9a-fA-F.:]+ [0-9]+ [0-9]+ curl$' "$LOG/connect.log" || {
  echo "FAIL: a connection was captured but not attributed to curl"
  echo "captured comms were:"; awk '{print $5}' "$LOG/connect.log" | sort -u
  exit 1; }
echo "PASS: the curl connection is attributed to process 'curl'"

# sendto(): 50 unconnected UDP sends to one TEST-NET address within a second.
# The agent must report it, once.
# The shell (not root) owns the logs, so reading them needs no sudo.
# shellcheck disable=SC2024
sudo timeout 6 "$BIN" > "$LOG/udp.log" 2> "$LOG/udp.err" &
sleep 1
python3 -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(50):
    # The tracepoint fires at syscall entry, before any firewall verdict; under
    # block mode the send itself may fail with EPERM. The event is what we test.
    try:
        s.sendto(b'x', ('192.0.2.1', 9999))
    except OSError:
        pass
"
sleep 2
wait || true
echo "=== captured ==="; head -20 "$LOG/udp.log" || true
echo "=== stderr ==="; head -20 "$LOG/udp.err" || true
n="$(grep -cE '^LEGIONU 192\.0\.2\.1 9999 [0-9]+ python3$' "$LOG/udp.log" || true)"
[ "$n" -ge 1 ] || { echo "FAIL: the UDP sendto was not captured as LEGIONU"; exit 1; }
[ "$n" -eq 1 ] || { echo "FAIL: $n lines for 50 sends within a second (no de-dup)"; exit 1; }
echo "PASS: one LEGIONU line for 50 UDP sends, attributed to python3"
