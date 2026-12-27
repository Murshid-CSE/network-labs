"""Read-only Netmiko observation of a throwaway Linux routing table."""
import difflib
import json
from pathlib import Path
import socket
import subprocess
from tempfile import TemporaryDirectory
import time

import netmiko

from common import command, require, stop


def configure():
    require(Path("/.dockerenv").is_file() and {n for _, n in socket.if_nameindex()} == {"lo"},
            "Expected a new loopback-only Docker network namespace")
    require(Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() == "1",
            "Expected forwarding in the lab router")
    command("ip", "link", "add", "transit", "type", "veth", "peer", "name", "peer0")
    for device, suffix in (("transit", "01"), ("peer0", "02")):
        command("ip", "link", "set", device, "address", "02:00:00:00:00:" + suffix, "up")
    command("ip", "addr", "add", "192.0.2.1/30", "dev", "transit")
    command("ip", "neigh", "add", "192.0.2.2", "lladdr", "02:00:00:00:00:02",
            "dev", "transit", "nud", "permanent")
    change("add")


def change(action):
    command("ip", "route", action, "198.51.100.0/24", "via", "192.0.2.2", "metric", "25")


def snapshot(session):
    state = {}
    for key, cmd in (("interfaces", "ip -br link"), ("neighbors", "ip -4 neigh show"),
                     ("routes", "ip -4 route show")):
        output = session.send_command(cmd, read_timeout=8)
        require(output and "denied" not in output.lower(), f"Failed to read {key}")
        # Keep only name and operational state for interfaces.
        rows = [line.split() for line in output.splitlines() if line.strip()]
        if key == "interfaces":
            rows = [[name.split("@")[0], status] for name, status, *_ in rows]
        state[key] = sorted(" ".join(words) for words in rows)
    return state


def collect(directory):
    for name in ("host", "client"):
        command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "lab",
                "-f", str(directory / name))
    home = Path("/home/observer/.ssh")
    home.mkdir(mode=0o700)
    authorized = home / "authorized_keys"
    authorized.write_text("restrict,pty " + (directory / "client.pub").read_text())
    authorized.chmod(0o600)
    command("chown", "-R", "observer:observer", str(home))
    known = directory / "known_hosts"
    known.write_text("[127.0.0.1]:2222 " + (directory / "host.pub").read_text())
    config = directory / "sshd_config"
    config.write_text(f"""Port 2222
ListenAddress 127.0.0.1
HostKey {directory}/host
PidFile {directory}/sshd.pid
AllowUsers observer
UsePAM yes
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthenticationMethods publickey
PermitRootLogin no
DisableForwarding yes
PrintMotd no
""")
    with subprocess.Popen(["/usr/sbin/sshd", "-D", "-e", "-f", str(config)]) as process:
        try:
            for _ in range(100):
                require(process.poll() is None, "sshd failed")
                if "127.0.0.1:2222" in command("ss", "-Hlnt"):
                    break
                time.sleep(0.02)
            with netmiko.ConnectHandler(device_type="linux", host="127.0.0.1", port=2222,
                                        username="observer", use_keys=True, allow_agent=False,
                                        key_file=str(directory / "client"), ssh_strict=True,
                                        alt_host_keys=True, alt_key_file=str(known)) as session:
                before = snapshot(session)
                change("del")
                try:
                    during = snapshot(session)
                finally:
                    change("add")
                after = snapshot(session)
        finally:
            stop(process)
    return {"driver": "netmiko linux " + netmiko.__version__,
            "before": before, "withdrawn": during, "restored": after}


def differences(result):
    def rows(snapshot):
        return [f"{key} | {value}" for key, values in snapshot.items() for value in values]

    lines = []
    for a, b in (("before", "withdrawn"), ("withdrawn", "restored")):
        lines.extend(difflib.unified_diff(rows(result[a]), rows(result[b]),
                                          fromfile=a, tofile=b, lineterm=""))
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    configure()
    with TemporaryDirectory() as tmp:
        report = collect(Path(tmp))
    folder = Path("/results/automation")
    folder.mkdir(parents=True)
    (folder / "observed.json").write_text(json.dumps(report, indent=2) + "\n")
    (folder / "routes.diff").write_text(differences(report))
