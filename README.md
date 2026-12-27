# Network labs

**How can a server reply to every ping while the client receives none?**

In a four-node Linux network, the server received two requests and sent two replies. Neither reply reached the client. The backup path carried traffic toward the server, but one router had lost the route back. Restoring that single route brought both replies back while the primary link stayed down.

[Inspect the failure](docs/routing.md) · [Compare all six routing states](evidence/routing/observed.json) · [Check the model](evidence/routing/model.json)

```mermaid
flowchart LR
    C[Client] --- E[Edge]
    E -. Primary down .-> K[Core]
    E == Backup request ==> K
    K --- S[Server]
    K -. Missing return route .-> X["No route to client LAN"]
    classDef failure fill:#451a24,color:#fecdd3,stroke:#fb7185
    class X failure
```

## Five experiments

| Question | Observation from the saved run | Inspect |
|---|---|---|
| [Where does TCP end and TLS begin?](docs/tcp.md) | TCP setup took 65 µs on loopback. ClientHello first appeared in frame 4. | [PCAP](evidence/tcp/setup.pcap) |
| [Can a successful ping hide a missing route?](docs/routing.md) | Six Linux outcomes agreed with RouteProof. Only the combined failure lost replies. | [Probe log](evidence/routing/observed.json) |
| [Did the resolver use its cache?](docs/dns.md) | Three A lookups generated two upstream queries. One returned NXDOMAIN. | [PCAP](evidence/dns/resolution.pcap) |
| [Why is a listening service unreachable?](docs/linux.md) | A single dropped SYN left the client in SYN-SENT. Removing the rule restored the reply. | [PCAP](evidence/linux/filter.pcap) |
| [What changed on the router?](docs/automation.md) | Netmiko observed one static route disappear and return. The interface and neighbor lists stayed stable. | [Diff](evidence/automation/routes.diff) |

## What changes with dynamic routing?

In the [four-router RouteProof lab](https://github.com/Murshid-CSE/RouteProof/tree/17793a359a2317ea2c0c2254396e58258aa8e087/labs/frr), OSPF moved from cost 5 to 11 and back across three link failures and repairs. In a separate BGP run, changing local preference switched the selected path while both links stayed up. The lab includes FRRouting configurations, Linux next hops, neighbor states and timing logs.

## Check the evidence offline

From this directory with Python 3.10 or newer, run the following commands. No installation or administrator access is needed for the saved evidence.

```sh
python -X utf8 verify.py
python -X utf8 -m unittest -v
```

The [checker](verify.py) reads the three packet captures, compares them with the summaries and checks the route and counter snapshots. The [tests](test_evidence.py) also alter temporary copies to check that a wrong ACK, an invented cache hit, missing restoration and other contradictions fail validation. The PCAP reader covers only the small Ethernet/IPv4 fixtures produced here.

## Reproduce the experiments

Use a local Docker Engine running Linux containers. The build downloads Ubuntu packages and Netmiko. The running experiments publish no ports and use no personal traffic. The lab requires four free `/28` subnets under `10.251.{10,30,90,91}.0`. A subnet conflict stops the run. Leave existing networks in place.

```sh
python -X utf8 run.py
```

The runner saves a separate timestamped folder under `runs/`. Use `python -X utf8 verify.py runs/<timestamp>` to check it again. A fresh run can have different ports, packet timings and interface names. The saved [run metadata](evidence/run.json) and [package versions](evidence/packages.txt) describe the example. Package versions may change on rebuild.

**Optional model comparison.** Use a trusted checkout of [RouteProof at the recorded revision](https://github.com/Murshid-CSE/RouteProof/tree/575daa6130ae7dee1b4d261a8b859f3f9f378739) alongside this repository, with its Python dependencies installed. The runner imports the checkout’s local Python modules only when the option below is given.

```sh
python -X utf8 run.py --routeproof ../RouteProof
```

The default run measures Linux alone. The model comparison evaluates one ICMP exchange under six conditions. The separate RouteProof seven-check demo covers other services and policies.

### Isolation and cleanup

- The loopback and automation containers start with `--network none`. SSH listens only on the automation container’s loopback interface. Its temporary keys stay inside that container.
- Routing uses four dedicated bridges with IP masquerading disabled. The script removes Docker’s default routes before testing and sends probes only between the two lab endpoints.
- The scripts grant `NET_ADMIN` inside disposable containers. They use no privileged container, host network, host-mounted credentials or Docker socket mount. Run them through `run.py`.
- The runner removes its containers and networks on exit. If interrupted by a forced shutdown, inspect `docker ps -a` and `docker network ls` for the exact run prefix before removing any leftover resources. Built images and local results remain available for another run.

[Study questions and answers](docs/practice.md) · [RouteProof](https://github.com/Murshid-CSE/RouteProof) · [RelayFlow](https://github.com/Murshid-CSE/RelayFlow)
