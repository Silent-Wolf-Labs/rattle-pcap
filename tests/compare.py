#!/usr/bin/env python3
"""compare.py PROGRAM: checks pcapinfo against this file's own reading of pcap files, and against tshark if it is installed.

The proofs show that the code does what specs/Lib.antt says. This looks for mistakes in what that file says.
"""
import itertools
import random
import shutil
import struct
import subprocess
import sys
import tempfile

MAGIC = {"micros": 0xA1B2C3D4, "nanos": 0xA1B23C4D}
SIGN = {"little": "<", "big": ">"}


def header(order, precision, major=2, minor=4, snapshot=262144, link=1, reserved=(0, 0)):
    return struct.pack(SIGN[order] + "IHHIIII", MAGIC[precision], major, minor, *reserved, snapshot, link)


def packet(order, data, seconds=0, fraction=0, original=None, captured=None):
    numbers = seconds, fraction, len(data) if captured is None else captured, len(data) if original is None else original
    return struct.pack(SIGN[order] + "IIII", *numbers) + data


def expected(data):
    """What `pcapinfo --hex` has to print, and its status."""
    if len(data) < 24:
        return "error: truncated\n", 1
    for order, precision in itertools.product(SIGN, MAGIC):
        magic, major, minor, _, _, snapshot, link = struct.unpack(SIGN[order] + "IHHIIII", data[:24])
        if magic == MAGIC[precision]:
            break
    else:
        return "error: not pcap\n", 1
    if (major, minor) != (2, 4):
        return "error: unsupported version\n", 1
    lines, at, digits = [f"{order} {precision} snapshot={snapshot} link={link}"], 24, 6 if precision == "micros" else 9
    while at < len(data):
        if at + 16 > len(data):
            return "\n".join(lines + ["error: truncated packet header"]) + "\n", 1
        seconds, fraction, captured, original = struct.unpack_from(SIGN[order] + "IIII", data, at)
        at += 16
        if at + captured > len(data):
            return "\n".join(lines + ["error: truncated packet"]) + "\n", 1
        lines.append(f"{seconds}.{fraction:0{digits}} captured={captured} original={original} {data[at:at + captured].hex()}")
        at += captured
    return "\n".join(lines) + "\n", 0


def inputs(rng):
    for order, precision in itertools.product(SIGN, MAGIC):
        whole = header(order, precision, snapshot=0x01020304, link=0x0A0B0C0D, reserved=(7, 9))
        yield from (whole[:n] for n in range(24))
        yield from (header(order, precision, *version) for version in ((2, 3), (2, 5), (1, 4), (3, 4), (4, 2), (0x200, 0x400)))
        for at in range(24):  # each byte changed
            yield whole[:at] + bytes([whole[at] ^ rng.randrange(1, 256)]) + whole[at + 1 :]
        yield from (whole[:4] + rng.randbytes(20) for _ in range(20))
        file = whole + b"".join(
            packet(order, rng.randbytes(size), rng.randrange(2**32), rng.randrange(2**32), rng.randrange(2**32))
            for size in (0, 1, 15, 16, 17, 60)
        )
        yield from (file[:n] for n in range(24, len(file) + 1))  # cut at each place
        for captured in (1, 2**16, 2**31 - 1, 2**31, 2**32 - 16, 2**32 - 1):  # a length that the file doesn't have
            yield file + packet(order, b"", captured=captured)
        for _ in range(60):  # a byte changed after the header
            at = rng.randrange(24, len(file))
            yield file[:at] + rng.randbytes(1) + file[at + 1 :]
    yield from (rng.randbytes(rng.randrange(60)) for _ in range(50))


def against_tshark(program, rng):
    agree = 0
    for order, precision in itertools.product(SIGN, MAGIC):
        unit = 10**6 if precision == "micros" else 10**9
        file = header(order, precision) + b"".join(
            packet(order, data, rng.randrange(2**31), rng.randrange(unit), len(data) + rng.randrange(100))
            for data in (rng.randbytes(rng.randrange(14, 200)) for _ in range(40))
        )
        with tempfile.NamedTemporaryFile(suffix=".pcap") as saved:
            saved.write(file)
            saved.flush()
            fields = ["frame.time_epoch", "frame.cap_len", "frame.len"]
            command = ["tshark", "-n", "-r", saved.name, "-T", "fields"] + [word for field in fields for word in ("-e", field)]
            theirs = subprocess.run(command, capture_output=True, text=True, timeout=60).stdout.splitlines()
        ours = subprocess.run([program], input=file, capture_output=True, timeout=10).stdout.decode().splitlines()[1:]
        for one, other in itertools.zip_longest(ours, theirs, fillvalue=""):
            mine, (time, captured, length) = one.replace("=", " ").split(), other.split()
            if mine[0].ljust(len(time), "0") == time and (mine[2], mine[4]) == (captured, length):
                agree += 1
            else:
                print(f"WRONG against tshark: {one!r}, not {other!r}")
    print(f"{agree} of 160 packets agree with tshark")
    return agree == 160


def main():
    program, rng, wrong, count = sys.argv[1], random.Random(1), 0, 0
    for count, data in enumerate(inputs(rng), 1):
        ran = subprocess.run([program, "--hex"], input=data, capture_output=True, timeout=10)
        if (ran.stdout.decode(), ran.returncode) != expected(data):
            wrong += 1
            print(f"WRONG {data.hex()}: {ran.stdout!r} {ran.returncode}, not {expected(data)!r}")
    print(f"{count - wrong} of {count} files agree with this script's own reading")
    if shutil.which("tshark"):
        wrong += not against_tshark(program, rng)
    else:
        print("tshark isn't installed, so nothing was compared with it")
    sys.exit(wrong != 0)


main()
