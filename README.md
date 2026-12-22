# rattle-pcap

[![rattle.run](https://rattle.run/badge/Silent-Wolf-Labs/rattle-pcap.svg)](https://rattle.run/Silent-Wolf-Labs/rattle-pcap)

An **experimental, unofficial** reader for classic pcap files, written in [Rattle](https://github.com/anthropics/rattle) with proofs. It is not made or endorsed by Anthropic, and it isn't for production use.

It reads a whole file from memory: the header, each packet's time and lengths, and its bytes, which it borrows instead of copying. It takes both byte orders, and microseconds or nanoseconds. It doesn't decode what is in a packet, and doesn't read pcapng.

## Try it

You need x86-64 Linux with AVX2, and nothing else:

```sh
curl -fLO https://github.com/Silent-Wolf-Labs/rattle-pcap/releases/download/v0.1.0/pcapinfo-v0.1.0-linux-x86_64-avx2.tar.gz
curl -fLO https://github.com/Silent-Wolf-Labs/rattle-pcap/releases/download/v0.1.0/SHA256SUMS
sha256sum --check SHA256SUMS
tar -xzf pcapinfo-v0.1.0-linux-x86_64-avx2.tar.gz
cd pcapinfo-v0.1.0-linux-x86_64-avx2
./pcapinfo < capture.pcap   # any classic pcap file of yours
```

## What is proved

For any input, `pcap::read`:

- never reads out of bounds, overflows or panics, and always finishes
- returns exactly what [`pcap/specs/Lib.antt`](pcap/specs/Lib.antt) says, for files that it accepts, that it refuses, and that are cut off

The same holds of `file_header`, `packets` and `packet`, which read the parts.

There is no unsafe code, axiom or unproved module in this repository.

## What isn't

- **That the spec is the real format.** Read it against [the pcap draft](https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcap/). `tests/compare.py` looks for mistakes in it.
- **What `pcapinfo` prints.** Its verdict only covers safety.
- **Running out of memory or stack.** Either stops the program.
- **Rattle itself.** It is a research preview that has not been security audited. See its `docs/THREAT_MODEL.md`.

It accepts only version 2.4, so it may refuse old files that other tools read. It reports odd lengths and times as the file has them, such as a packet that is longer than the file's snapshot length.

## Demo

```sh
tests/ci.sh results   # builds it all, with its own download of swl-rattle
demo/demo.sh          # PAUSE=1 waits between steps
```

It reads a good file and a hostile one. Then it deletes the check that caught the hostile one, and the build refuses the result.

## Build

You need x86-64 Linux with AVX2, 16 GiB of memory, gcc, Bazelisk installed as `bazel`, and [swl-rattle v0.1.2](https://github.com/Silent-Wolf-Labs/swl-rattle/releases/tag/v0.1.2). Say where you installed that, in a file named `user.bazelrc`:

```
common --override_module=rattle=/home/you/.local/opt/swl-rattle-v0.1.2-linux-x86_64-avx2/rattle
```

Then:

```sh
bazel build //...
python3 tests/compare.py build/bin/cli/pcapinfo
build/bin/cli/pcapinfo < capture.pcap
```

`tests/ci.sh results` does all of that with its own download of swl-rattle. The first build also proves Rattle's standard library, so it takes several minutes. While you edit, `bazel run //pcap:pcap.dev` checks only the library, in seconds.

## Checks on GitHub

Each push builds and proves this repository with swl-rattle's **recorded proof results** for Rattle's own logic and library. That trusts those results instead of proving them again, and takes about 2 GB of memory. Running the workflow by hand also proves them from scratch.

## License

Copyright 2026 Silent Wolf Labs. Licensed under the [Apache License 2.0](LICENSE).
