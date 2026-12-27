# Did the resolver use the cache?

[Setup and cleanup](../README.md#reproduce-the-experiments) · [Experiment](../experiments/resolution.py) · [Trace](../evidence/dns/resolution.pcap) · [Lookup log](../evidence/dns/observed.json)

```mermaid
sequenceDiagram
    participant C as Client
    participant R as dnsmasq · 1053
    participant A as Test zone · 5300
    C->>R: edge.lab.test A
    R->>A: Query
    A-->>R: 192.0.2.42
    R-->>C: TTL 60
    C->>R: edge.lab.test A
    R-->>C: Cached answer · TTL 59
    C->>R: missing.lab.test A
    R->>A: Query
    A-->>R: NXDOMAIN with SOA
    R-->>C: NXDOMAIN
```

The generated zone answers only the two A questions used here. A fresh dnsmasq process uses no host files or system resolvers. All three processes use loopback.

| Client query | Frames | Reply | Answer TTL | Upstream requests |
|---|---|---|---:|---:|
| `edge.lab.test.` A | 1–4 | NOERROR, 192.0.2.42 | 60 s | 1 |
| Same question after 1.2 s | 5–6 | NOERROR, 192.0.2.42 | 59 s | 0 |
| `missing.lab.test.` A | 7–10 | NXDOMAIN | None | 1 |

**How to tell.** In Wireshark, decode UDP ports 1053 and 5300 as DNS. Filter on `dns.flags.response == 0 && udp.dstport == 5300`. Only frames 2 and 8 should remain. There is no upstream packet for the second lookup. A short response time alone would be weak evidence of caching.

**Diagnose the missing record.** A response arrived with code 3 and no A record. Its authority section carries a 30-second SOA TTL. Check the spelling and the zone’s records before investigating transport loss. The run does not repeat the negative query, so it makes no claim about negative cache hits.

**Repeat.** Run `python -X utf8 run.py`. Check the new `dns/observed.json` and `dns/resolution.pcap` together. The resolver exits after the capture, so each new run starts with a cold cache.
