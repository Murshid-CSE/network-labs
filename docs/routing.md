# The ping that hid a broken backup

[Setup and cleanup](../README.md#reproduce-the-experiments) · [Linux runner](../routing.py) · [Raw routes and pings](../evidence/routing/observed.json) · [Model comparison](../evidence/routing/model.json)

```mermaid
flowchart LR
    PC["Client .10.2"] --- E["Edge .10.3"]
    E --- P["Primary .90.2 ↔ .90.3 • metric 10"] --- K["Core .30.2"]
    E --- B["Backup .91.2 ↔ .91.3 • metric 50"] --- K
    K --- S["Server .30.3"]
```

All addresses begin with `10.251`. Every segment is a `/28`. The client uses `10.251.10.3` as its gateway. The server uses `10.251.30.2`. The edge router needs a path to `10.251.30.0/28`. The core needs one to `10.251.10.0/28`.

## Change one condition at a time

| Step | Preferred path | Core route back | Requests at server | Replies sent by server | Replies at client |
|---|---|---|---:|---:|---:|
| Baseline | Primary | Primary and backup | 2 | 2 | 2 |
| Remove the backup return route | Primary | Primary only | 2 | 2 | 2 |
| Put it back and withdraw the primary | Backup | Backup | 2 | 2 | 2 |
| Remove the backup return route again | Backup | Unreachable | 2 | 2 | 0 |
| Restore only the backup return route | Backup | Backup | 2 | 2 | 2 |
| Restore the preferred link and routes | Primary | Primary and backup | 2 | 2 | 2 |

**What isolated the fault?** Look at `broken` in the [saved observations](../evidence/routing/observed.json). On edge, `ip route get 10.251.30.3` selects `10.251.91.3`. The server’s Linux ICMP counters `InEchos` and `OutEchoReps` each increase by two. On core, `ip route get 10.251.10.2` reports unreachable. The client receives nothing. Restoring `10.251.10.0/28 via 10.251.91.2 metric 50` on core restores delivery with the primary still down.

**Why did the second test pass?** Both paths have the same destination prefix length, so the lower metric wins. A successful ping while the primary is healthy never exercised the missing backup route. Testing a planned failure uncovered it.

## Reproduce

Run `python -X utf8 run.py` with the [optional RouteProof checkout](../README.md#reproduce-the-experiments) for a parallel prediction. Inspect `routing/observed.json` in the new results. The runner records all four route tables in each state, changes both primary interfaces explicitly and checks that the final tables match the baseline. Docker removes the bridges after the containers exit.

The [comparison](../compare.py) uses RouteProof’s four-node kernel-validation topology. All six observed yes/no outcomes matched the prediction in the saved run. There are five distinct states and a final repeat of the baseline. These steady-state static routes do not measure OSPF or BGP convergence. The server counters describe this isolated namespace during two probes per state.

**Setup finding.** With Docker’s `--internal` bridge option on the test machine, even the baseline returned 0/2 and the server saw zero requests. The test now uses dedicated bridges, disables masquerading and removes Docker’s default routes before probing. A failed baseline invalidates the experiment.
