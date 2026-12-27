# TCP setup and the first TLS record

[All labs and setup](../README.md#reproduce-the-experiments) · [Experiment](../experiments/handshake.py) · [Trace](../evidence/tcp/setup.pcap) · [Decoded frames](../evidence/tcp/observed.json)

Both sockets use `127.0.0.1`. The port numbers identify direction. The client trusts only the temporary lab certificate for this connection. The server and client exchange one byte each after negotiating TLS.

```mermaid
sequenceDiagram
    participant C as Client 37096
    participant S as Server 8443
    C->>S: 1 · SYN · seq 0
    S->>C: 2 · SYN ACK · seq 0, ack 1
    C->>S: 3 · ACK · seq 1, ack 1
    C->>S: 4 · TLS ClientHello · 242 bytes
```

| Frame | Elapsed from SYN | Direction | Flags or payload | Relative seq | Relative ack |
|---|---:|---|---|---:|---:|
| 1 | 0 µs | Client → server | SYN | 0 | — |
| 2 | 35 µs | Server → client | SYN, ACK | 0 | 1 |
| 3 | 65 µs | Client → server | ACK | 1 | 1 |
| 4 | 1,575 µs | Client → server | ClientHello | 1 | 1 |

**Read the boundary.** Each SYN consumes one sequence number. The ACK in frame 3 carries no data, so frame 4 starts at the same relative sequence. The ACK field in frame 1 is insignificant because its ACK flag is clear.

**Diagnose a delay.** The capture shows 1,510 µs between the final ACK and the first TLS record. That interval can include application scheduling and TLS setup. A loopback capture cannot estimate internet latency. The client reports TLS 1.3 and verifies a reply. The four-frame trace alone stops before protocol negotiation completes.

**Repeat.** Run `python -X utf8 run.py`. In Wireshark, open `tcp/setup.pcap` from the results, filter on `tcp.port == 8443` and use relative sequence numbers. If needed, decode port 8443 as TLS. Verify that the third packet acknowledges the server’s SYN before the ClientHello appears. The container discards the temporary key and certificate on exit. This exercise isolates transport setup from [RelayFlow’s mutual TLS and resume logic](https://github.com/Murshid-CSE/RelayFlow).
