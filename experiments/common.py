"""Only the loopback device is captured. No resolver or service uses the host."""
from contextlib import contextmanager
from pathlib import Path
import select
import subprocess
import time


def command(*args):
    return subprocess.run(args, check=True, timeout=10, text=True,
                          stdout=subprocess.PIPE).stdout.strip()


def require(value, reason):
    if not value:
        raise RuntimeError(reason)


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


@contextmanager
def capture(path: Path, expression, count=None):
    args = ["tcpdump", "-Z", "root", "--immediate-mode", "-U", "-n", "-i", "lo",
            "-s", "0", "-w", str(path)]
    if count:
        args.extend(("-c", str(count)))
    with subprocess.Popen([*args, expression], stderr=subprocess.PIPE, bufsize=0) as proc:
        try:
            deadline = time.monotonic() + 5
            while True:
                remaining = max(0, deadline - time.monotonic())
                require(select.select([proc.stderr], [], [], remaining)[0], "tcpdump timed out")
                line = proc.stderr.readline()
                require(line, "Could not start tcpdump")
                if b"listening on" in line:
                    break
            yield
            if count:
                require(proc.wait(timeout=5) == 0, "Incomplete capture")
            else:
                time.sleep(0.25)  # Let libpcap flush the short exchange.
                stop(proc)
        finally:
            stop(proc)


def dissect(path, fields, *options):
    args = ["tshark", "-n", "-r", str(path), *options, "-T", "fields",
            "-E", "occurrence=f"]
    for field in fields:
        args.extend(("-e", field))
    raw = subprocess.run(args, check=True, timeout=10, text=True,
                         stdout=subprocess.PIPE).stdout
    return [dict(zip(fields, line.split("\t"), strict=True)) for line in raw.splitlines()]
