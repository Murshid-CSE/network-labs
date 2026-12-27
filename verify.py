"""Validate saved observations and packet bytes. No Docker or dependencies required."""
import argparse
import json
from pathlib import Path
import re

from packets import read_capture, require


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def tcp(folder):
    report = read(folder / "observed.json")
    frames = list(read_capture(folder / "setup.pcap", 6, {8443}))
    require(len(frames) == 4 and len(report["frames"]) == 4, "Expected four setup packets")
    syn, synack, ack, hello = frames
    require([p.flags for p in frames[:3]] == [2, 18, 16], "TCP setup flags")
    require(not any(p.payload for p in frames[:3]), "Expected three payload-free legs")
    require(hello.payload[:1] == b"\x16" and hello.payload[5:6] == b"\x01"
            and b"lab.test" in hello.payload, "Missing TLS ClientHello")
    require(report["negotiated_by_client"] == "TLSv1.3" and report["reply_verified"],
            "Peer did not complete the TLS exchange")
    client = syn.source
    for i, (f, entry) in enumerate(zip(frames, report["frames"]), 1):
        server = i == 2
        ports = (8443, client) if server else (client, 8443)
        seq = (f.seq - (synack.seq if server else syn.seq)) % (2**32)
        rel_ack = (f.ack - (syn.seq if server else synack.seq)) % (2**32) if i > 1 else 0
        require((f.source, f.dest) == ports and seq == int(i > 2) and rel_ack == int(i > 1),
                f"Unexpected direction or sequence in frame {i}")
        expected = [i, *ports, seq, rel_ack, len(f.payload)]
        actual = [int(entry[key]) for key in ["frame.number", "tcp.srcport", "tcp.dstport",
                                              "tcp.seq", "tcp.ack", "tcp.len"]]
        require(actual == expected and int(entry["tcp.flags"], 16) == f.flags,
                f"Packet and TCP summary disagree in frame {i}")
        require(entry["tls.handshake.type"] == ("1" if i == 4 else ""), "TLS record boundary")
        require(round(float(entry["frame.time_relative"]) * 1e6) == f.time_us - syn.time_us,
                "Frame time does not match the capture")
    return f"TCP established in {ack.time_us - syn.time_us} µs | ClientHello at +{hello.time_us - syn.time_us} µs"


def dns(folder):
    report = read(folder / "observed.json")
    a, b, c = report["lookups"]
    require([r["case"] for r in (a, b, c)] == ["cold", "warm", "missing"], "DNS cases")
    require([r["upstream_queries"] for r in (a, b, c)] == [1, 0, 1], "Cache behavior")
    require([r["rcode"] for r in (a, b, c)] == ["NOERROR", "NOERROR", "NXDOMAIN"],
            "Expected negative response for missing name")
    require(a["answers"] == b["answers"] == ["192.0.2.42"] and not c["answers"], "DNS A answer")
    require(0 < b["ttl"] < a["ttl"] <= 60 and c["ttl"] is None and c["soa_ttl"] == 30,
            "Record or authority TTL mismatch")
    require(report["upstream_log"] == ["edge.lab.test.", "missing.lab.test."], "Upstream log")
    frames = list(read_capture(folder / "resolution.pcap", 17, {1053, 5300}))
    require(len(frames) == 10, "Expected three local exchanges and two upstream exchanges")
    requests = []
    for q, r, dest, row in [(1, 4, 1053, a), (2, 3, 5300, a), (5, 6, 1053, b),
                            (7, 10, 1053, c), (8, 9, 5300, c)]:
        question, reply = frames[q-1], frames[r-1]
        req, res = question.payload, reply.payload
        require(question.dest == dest == reply.source and question.source == reply.dest
                and req[:2] == res[:2] and not req[2] & 128 and res[2] & 128, "DNS pair mismatch")
        name = "missing.lab.test" if row is c else "edge.lab.test"
        labels = b"".join(bytes([len(s)]) + s.encode() for s in name.split("."))
        query = labels + b"\x00\x00\x01\x00\x01"
        require(req[12:].lower().startswith(query) and row["type"] == "A" and
                row["name"] == name + ".", "Unexpected A question")
        require(res[3] & 15 == (3 if row is c else 0), "DNS wire response code")
        if row is not c:
            require(b"\xc0\x00\x02\x2a" in res, "Address missing from response")
            if dest == 1053:
                require(int.from_bytes(res[18+len(query):22+len(query)], "big") == row["ttl"],
                        "DNS TTL differs from trace")
        requests.append((q, name, dest))
    observed = [(int(r["frame.number"]), r["dns.qry.name"].lower(), int(r["udp.dstport"]))
                for r in report["queries_on_wire"]]
    require(requests == observed, "Query list differs from captured requests")
    return f"DNS TTL {a['ttl']} → {b['ttl']} s | 3 lookups, 2 upstream queries | NXDOMAIN"


def linux(folder):
    report = read(folder / "observed.json")
    probes = report["probes"]
    frames = list(read_capture(folder / "filter.pcap", 6, {18080}))
    require([r["case"] for r in probes] == ["baseline", "blocked", "repaired"], "Probe cases")
    for p in frames:
        require(p.payload in (b"", b"?", b"!"), "Unexpected test payload")
    syns = [(n, p.source, p.dest, p.flags) for n, p in enumerate(frames, 1) if p.flags & 2]
    require(syns == [(int(r["frame.number"]), int(r["tcp.srcport"]), int(r["tcp.dstport"]),
                      int(r["tcp.flags"], 16)) for r in report["syn_frames"]], "SYN summary")
    for row in probes:
        require("dev lo" in row["route"] and "LISTEN" in row["listener"], "Listener or route missing")
        port = row["source_port"]
        flags = [flags for _, src, dst, flags in syns if port in (src, dst)]
        if row["case"] == "blocked":
            require("SYN-SENT" in row["state"] and flags == [2] and
                    row["result"] == "pending at 400 ms", "Blocked probe must wait without reply")
            for field, expected in [("before", "0"), ("after", "1")]:
                match = re.search(r"^\s*(\d+)\s+\d+\s+DROP.*dpt:18080", row[field], re.M)
                require(match and match.group(1) == expected, "Expected one new drop")
        else:
            require("ESTAB" in row["state"] and flags == [2, 18] and row["result"] == "reply"
                    and "DROP" not in row["after"], "Expected established control and repair")
    return "Linux listener stayed up | 1 SYN dropped | reply restored"


def routing(folder):
    rows = read(folder / "observed.json")
    require([r["case"] for r in rows] ==
            ["baseline", "latent", "failover", "broken", "repaired", "restored"], "Routing cases")
    for r in rows:
        name = r["case"]
        broken = name == "broken"
        path = "91" if name in ("failover", "broken", "repaired") else "90"
        require(f"via 10.251.{path}.3 " in r["edge_to_server"], f"Forward path {name}")
        reverse = r["core_to_pc"]
        require(reverse == "unreachable" if broken else f"via 10.251.{path}.2 " in reverse,
                f"Return path {name}")
        routes = r["routes"]
        require(set(routes) == {"pc", "edge", "core", "server"}, "Missing route table")
        for h, suffix in (("edge", "3"), ("core", "2")):
            table = "\n".join(routes[h])
            require("default" not in table, "Unexpected router default")
            require((f"via 10.251.90.{suffix} " in table) == (path == "90"), "Primary route")
            backup = h == "edge" or name not in ("latent", "broken")
            require((f"via 10.251.91.{suffix} " in table) == backup, "Backup route")
        require(r["server_delta"] == {"InEchos": 2, "OutEchoReps": 2}, "Server counters")
        require(r["sent"] == 2 and r["received"] == (0 if broken else 2)
                and f"2 packets transmitted, {r['received']} received" in "\n".join(r["ping"]),
                f"Unexpected ping result at {name}")
    require(rows[0]["routes"] == rows[-1]["routes"], "Original routes not restored")
    message = "Routing | client replies " + " → ".join(str(r["received"]) for r in rows)
    if (folder / "model.json").is_file():
        model = read(folder / "model.json")
        for row, prediction in zip(rows, model["predictions"], strict=True):
            require(row["case"] == prediction["case"] and
                    prediction["passed"] == (row["received"] == 2), "Model and Linux disagree")
        message += " | 6/6 match RouteProof"
    return message


def automation(folder):
    report = read(folder / "observed.json")
    before, withdrawn = report["before"], report["withdrawn"]
    require(report["restored"] == before, "Router failed to return to baseline")
    require(before["interfaces"] == withdrawn["interfaces"] and
            "transit UP" in before["interfaces"], "Unexpected interface change")
    require(before["neighbors"] == withdrawn["neighbors"] and
            any(n.startswith("192.0.2.2 dev transit ") for n in before["neighbors"]),
            "Unexpected neighbor change")
    route = "198.51.100.0/24 via 192.0.2.2 dev transit metric 25"
    require(route not in withdrawn["routes"] and
            sorted(withdrawn["routes"] + [route]) == before["routes"], "Wrong route withdrawn")
    diff = (folder / "routes.diff").read_text()
    require("-routes | " + route in diff and "+routes | " + route in diff, "Missing route delta")
    return "Netmiko | 1 static route withdrawn | original state restored"


def verify(root):
    for name, check in [("tcp", tcp), ("dns", dns), ("linux", linux), ("routing", routing),
                        ("automation", automation)]:
        print("PASS", check(root / name))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", nargs="?", type=Path, default=Path(__file__).parent / "evidence")
    verify(parser.parse_args().root)
