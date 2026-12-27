"""Collect a fresh run without overwriting the reviewed example evidence."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import uuid

from compare import compare
from routing import docker, forwarding_lab, IMAGE
from verify import verify

ROOT = Path(__file__).resolve().parent
AUTOMATION = "murshid-automation:local"


def build():
    for stage, tag in [("experiments", IMAGE), ("automation", AUTOMATION)]:
        subprocess.run(["docker", "build", "--target", stage, "-t", tag, "."],
                       cwd=ROOT, check=True)


def isolated(image, folder):
    name = "netlab-" + uuid.uuid4().hex[:10]
    options = ["--sysctl", "net.ipv4.ip_forward=1"] if image == AUTOMATION else []
    docker("create", "--network", "none", "--cap-add", "NET_ADMIN", "--hostname", "lab-router",
           "--name", name, *options, image)
    try:
        result = docker("start", "-a", name, check=False, timeout=90)
        if result.returncode or docker("inspect", "-f", "{{.State.ExitCode}}", name).stdout.strip() != "0":
            raise RuntimeError(result.stdout + result.stderr)
        docker("cp", name + ":/results/.", str(folder))
    finally:
        docker("rm", "-f", name)


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--routeproof", type=Path, help="Trusted RouteProof checkout for model comparison")
    args.add_argument("--no-build", action="store_true", help="Reuse previously built local images")
    options = args.parse_args()
    context = docker("context", "inspect", "-f", "{{.Endpoints.docker.Host}}").stdout.strip()
    if not os.environ.get("DOCKER_HOST", context).startswith(("unix://", "npipe://")):
        raise RuntimeError("Use a local Linux Docker engine")
    server = docker("version", "--format", "{{.Server.Os}} {{.Server.Version}}").stdout.strip()
    if not server.startswith("linux "):
        raise RuntimeError("Switch Docker to Linux containers")
    if not options.no_build:
        build()
    moment = datetime.now(timezone.utc)
    folder = ROOT / "runs" / moment.strftime("%Y%m%d-%H%M%S-%f")
    folder.mkdir(parents=True)
    print("Saving to", folder.relative_to(ROOT), flush=True)
    print("Capturing loopback TCP, DNS and packet filtering", flush=True)
    isolated(IMAGE, folder)
    print("Reading a Linux router with Netmiko", flush=True)
    isolated(AUTOMATION, folder)
    rows = forwarding_lab(folder / "routing")
    if options.routeproof:
        result = compare(options.routeproof, rows)
        (folder / "routing/model.json").write_text(json.dumps(result, indent=2) + "\n")
    else:
        print("Skipping optional model comparison. Use --routeproof to enable.")
    (folder / "run.json").write_text(json.dumps({
        "started_utc": moment.isoformat(), "docker_server": server,
        "scope": "three loopback exercises, one local Linux router and four Docker nodes"
    }, indent=2) + "\n")
    verify(folder)


if __name__ == "__main__":
    main()
