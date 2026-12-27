"""Correlate a missing reply with one filter counter in a loopback-only namespace."""
import errno
import select
import socket

from common import capture, command, dissect, require

ADDRESS = ("127.0.0.1", 18080)
RULE = ("INPUT", "-i", "lo", "-p", "tcp", "--dport", "18080", "--syn", "-j", "DROP")


def counters():
    return command("iptables", "-nvxL", "INPUT")


def observe(listener, case):
    row = {"case": case,
           "route": command("ip", "route", "get", "127.0.0.1").splitlines()[0],
           "listener": command("ss", "-Hlnt", "sport = :18080"),
           "before": counters()}
    with socket.socket() as client:
        client.setblocking(False)
        result = client.connect_ex(ADDRESS)
        require(result in (0, errno.EINPROGRESS), "Unexpected connect error")
        row["source_port"] = client.getsockname()[1]
        ready = select.select([], [client], [], 0.4)[1]
        row["state"] = command("ss", "-Hnt", f"sport = :{row['source_port']}")
        if ready:
            require(client.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0, "Connect failed")
            peer, _ = listener.accept()
            with peer:
                client.settimeout(2)
                peer.settimeout(2)
                client.sendall(b"?")
                require(peer.recv(1) == b"?", "Missing query")
                peer.sendall(b"!")
                require(client.recv(1) == b"!", "Missing reply")
            row["result"] = "reply"
        else:
            row["result"] = "pending at 400 ms"
        row["after"] = counters()
    return row


def run(folder):
    path = folder / "filter.pcap"
    with socket.socket() as listener, capture(path, "tcp port 18080"):
        listener.bind(ADDRESS)
        listener.listen(3)
        listener.settimeout(2)
        results = [observe(listener, "baseline")]
        command("iptables", "-I", *RULE)
        try:
            results.append(observe(listener, "blocked"))
        finally:
            command("iptables", "-D", *RULE)
        results.append(observe(listener, "repaired"))
    frames = dissect(path, ["frame.number", "tcp.srcport", "tcp.dstport", "tcp.flags"],
                      "-Y", "tcp.flags.syn == 1")
    return {"probes": results, "syn_frames": frames}
