"""Capture the TCP setup and the first TLS record of a local connection."""
import socket
import ssl
from tempfile import TemporaryDirectory
from concurrent.futures import ThreadPoolExecutor

from common import capture, command, dissect, require

ADDRESS = ("127.0.0.1", 8443)


def serve(listener, context):
    peer, _ = listener.accept()
    with peer:
        peer.settimeout(5)
        with context.wrap_socket(peer, server_side=True) as tls:
            require(tls.recv(1) == b"?", "Client marker missing")
            tls.sendall(b"!")


def run(folder):
    trace = folder / "setup.pcap"
    with TemporaryDirectory() as tmp, socket.socket() as listener:
        key, cert = tmp + "/key.pem", tmp + "/cert.pem"
        command("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
                "-subj", "/CN=lab.test", "-addext", "subjectAltName=DNS:lab.test",
                "-keyout", key, "-out", cert)
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(cert, key)
        client = ssl.create_default_context(cafile=cert)
        client.minimum_version = ssl.TLSVersion.TLSv1_3
        listener.bind(ADDRESS)
        listener.listen(1)
        listener.settimeout(5)
        with capture(trace, "tcp port 8443", count=4), ThreadPoolExecutor(1) as pool:
            worker = pool.submit(serve, listener, server)
            with socket.create_connection(ADDRESS, timeout=5) as raw:
                with client.wrap_socket(raw, server_hostname="lab.test") as tls:
                    tls.sendall(b"?")
                    require(tls.recv(1) == b"!", "Server marker missing")
                    negotiated = tls.version()
            worker.result(timeout=6)

    fields = ["frame.number", "frame.time_relative", "tcp.srcport", "tcp.dstport",
              "tcp.flags", "tcp.seq", "tcp.ack", "tcp.len", "tls.handshake.type"]
    frames = dissect(trace, fields, "-o", "tcp.relative_sequence_numbers:TRUE",
                     "-d", "tcp.port==8443,tls")
    return {"frames": frames, "negotiated_by_client": negotiated, "reply_verified": True}
