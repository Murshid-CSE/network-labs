"""Independent reader for this lab's little-endian Ethernet/IPv4 PCAPs only."""
from dataclasses import dataclass
import struct


def require(condition, message):
    if not condition:
        raise ValueError(message)


@dataclass
class Packet:
    time_us: int
    source: int
    dest: int
    payload: bytes
    flags: int = 0
    seq: int = 0
    ack: int = 0


def read_capture(path, protocol, ports):
    data = path.read_bytes()
    require(data[:4] == b"\xd4\xc3\xb2\xa1" and data[20:24] == b"\x01\0\0\0",
            "Expected microsecond Ethernet PCAP")
    cursor = 24
    while cursor < len(data):
        sec, us, size, original = struct.unpack_from("<IIII", data, cursor)
        cursor += 16
        raw = data[cursor:cursor + size]
        cursor += size
        require(len(raw) == size == original and size >= 42, "Truncated frame")
        require(raw[:14] == bytes(12) + b"\x08\x00", "Unexpected link header")
        ip = raw[14:]
        require(ip[0] == 0x45 and ip[9] == protocol, "Unexpected IP header")
        require(ip[12:20] == b"\x7f\0\0\x01" * 2, "Non-loopback address")
        require(int.from_bytes(ip[2:4], "big") == len(ip), "Inconsistent IP length")
        transport = ip[20:]
        src, dst = struct.unpack_from("!HH", transport)
        require({src, dst} & ports, "Unexpected port")
        t = sec * 1000000 + us
        if protocol == 6:
            seq, ack = struct.unpack_from("!II", transport, 4)
            offset = (transport[12] >> 4) * 4
            require(20 <= offset <= len(transport), "Invalid TCP header length")
            yield Packet(t, src, dst, transport[offset:], transport[13], seq, ack)
        else:
            yield Packet(t, src, dst, transport[8:])
