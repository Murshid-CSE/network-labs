"""Optional cross-check with a trusted local checkout of Murshid-CSE/RouteProof."""
from pathlib import Path
import subprocess
import sys


def compare(root, observations):
    root = Path(root).resolve()
    if not (root / "labs" / "kernel_validation.py").is_file():
        raise ValueError("Provide the RouteProof checkout containing labs/kernel_validation.py")
    sys.path.insert(0, str(root))
    from labs.kernel_validation import Failure, apply_failures, evaluate, topology

    revision = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"],
                                       text=True).strip()
    if subprocess.check_output(["git", "-C", str(root), "status", "--porcelain",
                                "--", "routeproof", "labs"]):
        raise ValueError("Use a clean RouteProof source tree to record the comparison")
    network = topology()
    link = Failure(kind="link", target="primary")
    backup = Failure(kind="route", target="core:1")
    failures = {"baseline": [], "latent": [backup], "failover": [link],
                "broken": [link, backup], "repaired": [link], "restored": []}
    rows = []
    for row in observations:
        selected = failures[row["case"]]
        candidate = apply_failures(network, selected) if selected else network
        prediction, = evaluate(candidate)["checks"]
        rows.append({"case": row["case"], "passed": prediction["passed"],
                     "reason": prediction["reason"]})
    return {"routeproof_commit": revision, "predictions": rows}
