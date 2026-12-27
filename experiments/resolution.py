"""A real dnsmasq cache backed by one deterministic local DNS zone."""
import socket
import subprocess
import threading
import time

import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rrset
import dns.rdatatype

from common import capture, command, dissect, require, stop

HOST = "127.0.0.1"
RECORD = "edge.lab.test."


def answer(upstream, done, log):
    while not done.is_set():
        try:
            packet, peer = upstream.recvfrom(4096)
        except socket.timeout:
            continue
        request = dns.message.from_wire(packet)
        question, = request.question
        reply = dns.message.make_response(request)
        reply.flags |= dns.flags.AA
        name = str(question.name).lower()
        if name == RECORD and question.rdtype == dns.rdatatype.A:
            reply.answer.append(dns.rrset.from_text(RECORD, 60, "IN", "A", "192.0.2.42"))
        else:
            reply.set_rcode(dns.rcode.NXDOMAIN)
            reply.authority.append(dns.rrset.from_text(
                "lab.test.", 30, "IN", "SOA", "ns.lab.test. admin.lab.test. 1 120 60 3600 30"))
        log.append(name)
        upstream.sendto(reply.to_wire(), peer)


def run(folder):
    trace = folder / "resolution.pcap"
    seen, rows = [], []
    done = threading.Event()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream:
        upstream.bind((HOST, 5300))
        upstream.settimeout(0.2)
        worker = threading.Thread(target=answer, args=(upstream, done, seen), daemon=True)
        worker.start()
        args = ["dnsmasq", "--no-daemon", "--conf-file=/dev/null", "--no-resolv",
                "--no-hosts", "--bind-interfaces", "--listen-address=127.0.0.1",
                "--port=1053", "--server=/lab.test/127.0.0.1#5300", "--cache-size=32"]
        with subprocess.Popen(args) as proc:
            try:
                for _ in range(100):
                    require(proc.poll() is None, "dnsmasq failed")
                    if "127.0.0.1:1053" in command("ss", "-Hlun"):
                        break
                    time.sleep(0.02)
                else:
                    raise RuntimeError("Resolver socket unavailable")
                with capture(trace, "udp port 5300 or udp port 1053", count=10):
                    for label, name in [("cold", RECORD), ("warm", RECORD),
                                        ("missing", "missing.lab.test.")]:
                        if label == "warm":
                            time.sleep(1.2)
                        before = len(seen)
                        query = dns.message.make_query(name, "A")
                        response = dns.query.udp(query, HOST, port=1053, timeout=3)
                        rows.append(dict(case=label, name=name, type="A",
                                         rcode=dns.rcode.to_text(response.rcode()),
                                         answers=[r.address for rr in response.answer for r in rr],
                                         ttl=response.answer[0].ttl if response.answer else None,
                                         soa_ttl=response.authority[0].ttl if response.authority else None,
                                         upstream_queries=len(seen) - before))
            finally:
                stop(proc)
                done.set()
                worker.join(1)
    packets = dissect(trace, ["frame.number", "dns.qry.name", "udp.dstport"],
                      "-d", "udp.port==1053,dns", "-d", "udp.port==5300,dns",
                      "-Y", "dns.flags.response == 0")
    return {"lookups": rows, "upstream_log": seen, "queries_on_wire": packets}
