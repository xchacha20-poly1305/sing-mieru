# sing-mieru

Mieru implementation based on sing framework.

We only implement TCP transport protocol because UDP has [vulnerability](https://github.com/enfein/mieru/issues/339).

## E2E benchmarks

Run `make bench_e2e` to compare sing-mieru with the upstream version pinned in
[e2e/go.mod](e2e/go.mod). Each run saves Go benchmark output to a new
`artifacts/e2e-bench.*` file. The default is three samples of one second per
case. For a longer run, use `make bench_e2e BENCH_TIME=3s BENCH_COUNT=5`.

Each workload runs all four client/server combinations on loopback. Hold
`server=` or `client=` fixed to compare the other endpoint. Both clients use
the standard handshake and high multiplexing. Each case warms up one session
before timing sequential, verified echo round trips.

- TCP64 and TCP256KiB send 64 bytes and 256 KiB over a TCP stream.
- UDP1200 sends a 1200-byte datagram through UDP Associate over TCP.

`ns/op` includes sending and checking the reply. `MB/s` counts the request
payload once per round trip. Allocation metrics cover the entire process,
including both endpoints, their relay handlers and the echo service.

### TCP echo throughput with an upstream server

With a Mieru v3.41.0 server, the sing-mieru client had lower 256 KiB echo
throughput even though it uploaded the same payload faster. These are medians
of three one-second samples on Linux amd64 loopback (Go 1.27.5).
Only the first row is part of `make bench_e2e`. The other rows are separate
diagnostic experiments.

| 256 KiB TCP workload | sing-mieru client | Upstream client |
| --- | ---: | ---: |
| Echo | 122 MB/s | 260 MB/s |
| Upload with an 8-byte acknowledgment | 801 MB/s | 116 MB/s |
| Download after an 8-byte request | 110 MB/s | 115 MB/s |
| Echo with the server's post-enqueue wait disabled | 440 MB/s | 364 MB/s |

The main source of the gap was [upstream's send queue backpressure](https://github.com/enfein/mieru/blob/v3.41.0/pkg/protocol/session.go#L1065-L1091).
When the queue shows no progress after a write, `writeChunk` requests a
100 µs sleep before checking again. The server slept about three times per
echo with either client, but those sleeps totaled 1.77 ms with sing-mieru
and 0.63 ms with upstream. Disabling just this wait on the server reversed
the throughput gap.

Client pacing appears to affect how long the server actually sleeps.
[sing-mieru queues fragments in batches](session.go#L759-L806), while the
upstream client uses the same wait as the server. More data arrived during
server sleeps with the upstream client. The exact scheduling mechanism
remains unverified. Echo results alone can therefore be misleading when
estimating one-way throughput.

## License

Original code in sing-mieru is licensed under the [GNU General Public License, version 3 or later](LICENSE) (GPL-3.0-or-later).

The protocol definitions and protobuf file are adapted from [mieru](https://github.com/enfein/mieru) and retains its [GNU General Public License, version 3 or later](LICENSE-MIERU).
