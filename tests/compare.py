#!/usr/bin/env python3
"""compare.py PROGRAM: checks pcapinfo against this file's own reading of headers, and against capinfos if it is installed.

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


def header(order, precision, major=2, minor=4, snapshot=262144, link=1, reserved=(0, 0)):
    sign = {"little": "<", "big": ">"}[order]
    return struct.pack(sign + "IHHIIII", MAGIC[precision], major, minor, *reserved, snapshot, link)


def expected(data):
    if len(data) < 24:
        return "error: truncated"
    for sign, order in (("<", "little"), (">", "big")):
        magic, major, minor, _, _, snapshot, link = struct.unpack(sign + "IHHIIII", data[:24])
        for precision, value in MAGIC.items():
            if magic == value:
                if (major, minor) != (2, 4):
                    return "error: unsupported version"
                return f"{order} {precision} snapshot={snapshot} link={link}"
    return "error: not pcap"


def main():
    program = sys.argv[1]
    rng = random.Random(1)
    inputs = []
    for order, precision in itertools.product(("little", "big"), MAGIC):
        whole = header(order, precision, snapshot=0x01020304, link=0x0A0B0C0D, reserved=(7, 9))
        inputs += [whole[:n] for n in range(25)] + [whole + b"more"]
        inputs += [header(order, precision, *version) for version in ((2, 3), (2, 5), (1, 4), (3, 4), (4, 2), (0x200, 0x400))]
        for at in range(24):  # each byte changed
            inputs.append(whole[:at] + bytes([whole[at] ^ rng.randrange(1, 256)]) + whole[at + 1 :])
        inputs += [whole[:4] + rng.randbytes(20) for _ in range(20)]
        inputs += [whole[:8] + rng.randbytes(16) for _ in range(20)]
    inputs += [rng.randbytes(rng.randrange(60)) for _ in range(50)]
    wrong = 0
    for data in inputs:
        ran = subprocess.run([program], input=data, capture_output=True, timeout=10)
        want = expected(data)
        if ran.stdout.decode().strip() != want or ran.returncode != want.startswith("error"):
            wrong += 1
            print(f"WRONG {data.hex()}: {ran.stdout!r} {ran.returncode}, not {want!r}")
    print(f"{len(inputs) - wrong} of {len(inputs)} inputs agree with this file's own reading")

    if shutil.which("capinfos"):
        agree = 0
        for order, precision in itertools.product(("little", "big"), MAGIC):
            with tempfile.NamedTemporaryFile(suffix=".pcap") as file:
                file.write(header(order, precision, snapshot=4321))
                file.flush()
                theirs = subprocess.run(["capinfos", file.name], capture_output=True, text=True, timeout=30).stdout
                ours = subprocess.run([program], stdin=open(file.name, "rb"), capture_output=True, text=True).stdout
            same = ours.strip() == f"{order} {precision} snapshot=4321 link=1" and "4321" in theirs
            same = same and ("nanosecond" in theirs) == (precision == "nanos") and "Ethernet" in theirs
            same = same and (f"{order.capitalize()}-endian" in theirs or "endian" not in theirs)
            agree += same
            if not same:
                wrong += 1
                print(f"WRONG against capinfos: {ours!r}\n{theirs}")
        print(f"{agree} of 4 variants agree with capinfos")
    else:
        print("capinfos isn't installed, so nothing was compared with it")
    sys.exit(wrong != 0)


main()
