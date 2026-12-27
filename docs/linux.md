# A listener that cannot accept the connection

[Setup and cleanup](../README.md#reproduce-the-experiments) · [Experiment](../experiments/observability.py) · [Trace](../evidence/linux/filter.pcap) · [Socket and filter evidence](../evidence/linux/observed.json)

```mermaid
flowchart LR
    C[Client] --> L[Loopback route]
    L --> F{INPUT}
    F -->|Allowed| S["Listener on 18080"]
    F -->|One SYN dropped| D["Client stays in SYN-SENT"]
```

The controlled change affects only the lab container. A temporary filter matches new TCP SYNs arriving on `lo` for port 18080. A 400 ms observation interval ends before the normal first retry in this run.

| Observation | Baseline | Rule active | Rule removed |
|---|---|---|---|
| `ip route get 127.0.0.1` | lo | lo | lo |
| `ss -Hlnt` on 18080 | LISTEN | LISTEN | LISTEN |
| Client socket | ESTAB | SYN-SENT | ESTAB |
| Matching DROP counter | Rule absent | 0 → 1 | Rule absent |
| Application | One-byte reply | Pending at 400 ms | One-byte reply |

**Read the trace.** Filter `tcp.flags.syn == 1` in Wireshark. The first and third attempts each have a SYN and SYN-ACK. The middle attempt from port 59976 has only a SYN. Filter `tcp.port == 59976` to isolate that attempt in this recording. A fresh run can assign another source port.

**Diagnosis.** The route exists and the server is still listening. During the failed attempt, the INPUT rule’s packet count increases by one. Removing just that rule brings the application reply back. SYN-SENT alone would not identify the cause. The client closes the pending socket after observing it, so the 400 ms mark is the measurement window.

**Repeat.** Run `python -X utf8 run.py` and compare the `before` and `after` values under `blocked` in `linux/observed.json`. The runner removes the exact rule in a cleanup block and verifies recovery before discarding the container.
