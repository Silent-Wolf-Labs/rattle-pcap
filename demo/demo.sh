#!/usr/bin/env bash
# Shows what the proofs give, in three steps. Run `tests/ci.sh results` first, and this once before an audience, since
# the last step is slow the first time. PAUSE=1 waits for Enter between steps.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
program=$PWD/build/bin/cli/pcapinfo
work=build-tools/demo
[ -x "$program" ] || { echo "run tests/ci.sh results first" >&2; exit 1; }
mkdir -p "$work"

say() { printf '\n\033[1m%s\033[0m\n' "$*"; }
run() { printf '$ %s\n' "$*"; bash -c "$*" || echo "(exit status $?)"; }
next() { if [ -n "${PAUSE:-}" ]; then read -rp "[Enter] "; fi; }

python3 - "$work" <<'P'
import struct, sys
def packet(second, data, claimed=None):
    return struct.pack("<IIII", 1766232000 + second, 250000 * second, claimed or len(data), len(data)) + data
def udp(text):
    data = struct.pack(">HHHH", 40000, 9999, 8 + len(text), 0) + text
    ip = struct.pack(">BBHHHBBH4s4s", 69, 0, 20 + len(data), 1, 0, 64, 17, 0, bytes([192, 0, 2, 1]), bytes([192, 0, 2, 2]))
    return bytes.fromhex("020000000002020000000001" "0800") + ip + data
start = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1)
good = start + packet(0, udp(b"hello")) + packet(1, udp(b"from a")) + packet(2, udp(b"proved parser"))
open(sys.argv[1] + "/good.pcap", "wb").write(good)
open(sys.argv[1] + "/hostile.pcap", "wb").write(good + packet(3, b"tiny", claimed=0xFFFFFFFF))
P

say "1. It reads an ordinary capture, as Wireshark does."
run "'$program' < $work/good.pcap"
if command -v tshark > /dev/null; then run "tshark -n -r $work/good.pcap -T fields -e frame.time_epoch -e frame.cap_len -e frame.len"; fi
next

say "2. A hostile file: its last packet has 4 bytes, and claims 4,294,967,295."
run "'$program' < $work/hostile.pcap"
next

say "3. Now delete the check that caught it. Would anything notice?"
rm -rf "$work/broken"
mkdir "$work/broken"
cp -r .bazelrc .bazelversion MODULE.bazel MODULE.bazel.lock user.bazelrc pcap "$work/broken"
check='if input.len() - 16 < length {'
sed -i "/$check/,/^    }/d" "$work/broken/pcap/src/lib.rt"
diff pcap/src/lib.rt "$work/broken/pcap/src/lib.rt" && { echo "the check wasn't found" >&2; exit 1; }
if (cd "$work/broken" && bazel run --define checked=take --curses=no --color=no //pcap:pcap.dev) > "$work/log" 2>&1; then
  echo "the broken parser was accepted" >&2
  exit 1
fi
grep -E '^error|^ *-->|^    goal' "$work/log" | cut -c1-160 || { tail -20 "$work/log" >&2; exit 1; }
say "It doesn't build. No test had to think of that file."
