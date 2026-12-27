"""Observe ICMP delivery on the four-node RouteProof topology using Linux routes."""
from contextlib import ExitStack
import json
import re
import subprocess
from uuid import uuid4

IMAGE = "murshid-network-labs:local"
# Each link uses a /28. Docker reserves .1, so our two nodes use .2 and .3.
LINKS = {"lan": (10, "pc", "edge"), "primary": (90, "edge", "core"),
         "backup": (91, "edge", "core"), "service": (30, "core", "server")}
NODES = ("pc", "edge", "core", "server")
ENDPOINTS = {"pc": "10.251.10.2", "server": "10.251.30.3"}
SCENARIOS = ("baseline", "latent", "failover", "broken", "repaired", "restored")


def docker(*args, check=True, timeout=45):
    proc = subprocess.run(["docker", *args], timeout=timeout, text=True, capture_output=True)
    if check and proc.returncode:
        raise RuntimeError(f"docker {args[0]} failed. {proc.stderr or proc.stdout}")
    return proc


def forwarding_lab(folder):
    prefix = f"netlab-{uuid4().hex[:10]}-"
    print(f"Isolated routing lab {prefix}", flush=True)

    def execute(host, *args, check=True):
        return docker("exec", prefix + host, *args, check=check)

    def ip(host, *args):
        return execute(host, "ip", *args).stdout.strip()

    def set_path(host, action, link):
        remote, hop = ("30", "3") if host == "edge" else ("10", "2")
        metric = "10" if link == "primary" else "50"
        ip(host, "route", action, f"10.251.{remote}.0/28", "via",
           f"10.251.{LINKS[link][0]}.{hop}", "metric", metric)

    def selected(host, destination):
        result = execute(host, "ip", "route", "get", ENDPOINTS[destination], check=False)
        if result.returncode:
            if "Network is unreachable" in result.stderr:
                return "unreachable"
            raise RuntimeError(result.stderr)
        return result.stdout.splitlines()[0].strip()

    def counters():
        lines = [s.split() for s in execute("server", "cat", "/proc/net/snmp").stdout.splitlines()
                 if s.startswith("Icmp:")]
        stats = dict(zip(*lines, strict=True))
        return {k: int(stats[k]) for k in ("InEchos", "OutEchoReps")}

    observations = []

    def record(name):
        routes = {h: [s.rstrip() for s in ip(h, "-4", "route", "show").splitlines()]
                  for h in NODES}
        forward, reverse = selected("edge", "server"), selected("core", "pc")
        start = counters()
        probe = execute("pc", "ping", "-n", "-c", "2", "-i", "0.25", "-W", "1",
                        ENDPOINTS["server"], check=False)
        if probe.returncode not in (0, 1):
            raise RuntimeError(probe.stderr)
        after = counters()
        summary = re.search(r"(\d+) packets transmitted, (\d+) received", probe.stdout)
        if not summary:
            raise RuntimeError(probe.stdout)
        sent, received = map(int, summary.groups())
        print(f"{name:10} client got {received}/{sent} replies", flush=True)
        observations.append({"case": name, "routes": routes, "edge_to_server": forward,
                             "core_to_pc": reverse, "sent": sent, "received": received,
                             "server_delta": {k: after[k] - start[k] for k in after},
                             "ping": probe.stdout.strip().splitlines()})

    def remove(kind, name):
        args = ["network", "rm", name] if kind == "network" else ["rm", "-f", name]
        docker(*args)

    with ExitStack() as cleanup:
        for label, (subnet, _, _) in LINKS.items():
            docker("network", "create", "--subnet", f"10.251.{subnet}.0/28",
                   "--opt", "com.docker.network.bridge.enable_ip_masquerade=false", prefix + label)
            cleanup.callback(remove, "network", prefix + label)
        for host in NODES:
            links = [(prefix + label, f"10.251.{subnet}.{2 if host == a else 3}")
                     for label, (subnet, a, b) in LINKS.items() if host in (a, b)]
            (network, address), *rest = links
            forward = int(host in ("edge", "core"))
            docker("run", "-d", "--name", prefix + host, "--network", network, "--ip", address,
                   "--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW",
                   "--sysctl", f"net.ipv4.ip_forward={forward}", IMAGE, "sleep", "600")
            cleanup.callback(remove, "container", prefix + host)
            for network, address in rest:
                docker("network", "connect", "--ip", address, network, prefix + host)
            if ip(host, "route", "show", "default"):
                ip(host, "route", "del", "default")
        ip("pc", "route", "add", "default", "via", "10.251.10.3", "metric", "10")
        ip("server", "route", "add", "default", "via", "10.251.30.2", "metric", "10")
        ports = {}
        for host in ("edge", "core"):
            for link in ("primary", "backup"):
                set_path(host, "add", link)
            data = json.loads(ip(host, "-j", "-4", "addr", "show"))
            ports[host] = next(dev["ifname"] for dev in data
                               if any(i["local"].startswith("10.251.90.") for i in dev["addr_info"]))
        record("baseline")
        set_path("core", "del", "backup")
        record("latent")
        set_path("core", "add", "backup")
        for host, port in ports.items():
            set_path(host, "del", "primary")
            ip(host, "link", "set", port, "down")
        record("failover")
        set_path("core", "del", "backup")
        record("broken")
        set_path("core", "add", "backup")
        record("repaired")
        for host, port in ports.items():
            ip(host, "link", "set", port, "up")
            set_path(host, "add", "primary")
        record("restored")

    folder.mkdir()
    (folder / "observed.json").write_text(json.dumps(observations, indent=2) + "\n")
    return observations
