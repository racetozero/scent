# Kernel path bench

How many packets per second scent takes from an `AF_PACKET` socket, against
readers that do nothing (`recvmsg`, one packet per call; `recvmmsg`, 64 per
call). A generator floods UDP to the container's own address, so each packet
crosses loopback and the closed ports answer with ICMP.

```sh
# Build this tool and two scent binaries for Linux (musl):
docker run --rm -v "$PWD/scripts/kernel-bench":/src -v scent-cargo:/usr/local/cargo/registry \
  -w /src rust:alpine sh -c 'apk add -q musl-dev && cargo build --release'
just linux "cargo build --release -p scent"   # then copy target/linux/release/scent
                                              # to scent-before or scent-after
docker run --rm --cap-add NET_RAW --cap-add NET_ADMIN \
  -v "$PWD/scripts/kernel-bench/target/release":/a:ro \
  -v "$PWD/scripts/kernel-bench":/s:ro -v "$PWD/target/linux/release":/b:ro \
  alpine sh /s/compare.sh
```

Counted plus reported drops must add up to what the generator caused (two
kept copies per packet: the UDP datagram and its ICMP answer). If they do not,
scent loses packets without saying so.
