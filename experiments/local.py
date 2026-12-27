import json
from pathlib import Path
import socket

import handshake
import observability
import resolution
from common import command, require


def main():
    require(Path("/.dockerenv").is_file() and {n for _, n in socket.if_nameindex()} == {"lo"},
            "Run this image through run.py in a loopback-only Docker container")
    root = Path("/results")
    for name, module in [("tcp", handshake), ("dns", resolution), ("linux", observability)]:
        print(f"Measuring {name}", flush=True)
        folder = root / name
        folder.mkdir(parents=True)
        result = module.run(folder)
        (folder / "observed.json").write_text(json.dumps(result, indent=2) + "\n")
    versions = command("dpkg-query", "-W", "tcpdump", "tshark", "iproute2", "iptables",
                       "dnsmasq-base", "openssl", "python3", "python3-dnspython", "iputils-ping")
    (root / "packages.txt").write_text(versions + "\n")


if __name__ == "__main__":
    main()
