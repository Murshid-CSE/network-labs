# Find the one route that changed

[Setup and cleanup](../README.md#reproduce-the-experiments) · [Observer](../experiments/automation.py) · [Snapshots](../evidence/automation/observed.json) · [Diff](../evidence/automation/routes.diff)

```mermaid
flowchart LR
    A[Netmiko] -->|Loopback SSH| B[Unprivileged observer]
    B -->|Read| T[Linux router]
    H[Lab harness] -->|Withdraw and restore| T
    T --- V["transit ↔ peer0"]
```

A Linux container has IP forwarding enabled and a virtual Ethernet pair. The harness assigns `192.0.2.1/30` to `transit`, installs a permanent test neighbor for `192.0.2.2` and adds a route for `198.51.100.0/24`. This is a management exercise. The separate [routing experiment](routing.md) tests actual packet delivery.

**Measure.** Netmiko uses its Linux driver to read `ip -br link`, `ip -4 neigh show` and `ip -4 route show` over SSH. The unprivileged observer reads the state before withdrawal, during withdrawal and after restoration. The harness makes the change separately. It generates temporary keys and pins the SSH host key for this run.

**Read the result.** The only missing line during withdrawal was the following route.

```text
198.51.100.0/24 via 192.0.2.2 dev transit metric 25
```

The transit interface stayed up. The neighbor remained permanent. Restoring the route reproduced the original normalized snapshot. Reaching the management socket alone would not reveal the missing prefix.

**Repeat.** Run `python -X utf8 run.py`, inspect the new `automation/routes.diff` and compare both surrounding snapshots. The test isolates the device from external networks and publishes no ports. It restores the route before the last read, stops the local SSH service and removes the container. The [regression tests](../test_evidence.py) also check that a missing neighbor or incorrect withdrawal fails validation.
