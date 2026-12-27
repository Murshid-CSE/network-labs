"""Regression checks using the bundled run. All edits target temporary copies."""
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import shutil
import tempfile
import unittest

import verify

FIXTURE = Path(__file__).parent / "evidence"


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = shutil.copytree(FIXTURE, Path(temp.name) / "evidence")

    def change(self, file, update):
        path = self.root / file
        data = verify.read(path)
        update(data)
        path.write_text(json.dumps(data))

    def test_complete_evidence(self):
        with redirect_stdout(StringIO()) as log:
            verify.verify(self.root)
        self.assertEqual(log.getvalue().count("PASS"), 5)
        self.assertIn("6/6 match RouteProof", log.getvalue())

    def test_optional_model(self):
        (self.root / "routing/model.json").unlink()
        self.assertNotIn("RouteProof", verify.routing(self.root / "routing"))

    def test_wrong_ack(self):
        self.change("tcp/observed.json", lambda r: r["frames"][2].update({"tcp.ack": "0"}))
        with self.assertRaisesRegex(ValueError, "TCP summary"):
            verify.tcp(self.root / "tcp")

    def test_nonlocal_address(self):
        path = self.root / "tcp/setup.pcap"
        data = bytearray(path.read_bytes())
        data[24 + 16 + 14 + 12] = 192
        path.write_bytes(data)
        with self.assertRaisesRegex(ValueError, "Non-loopback"):
            verify.tcp(self.root / "tcp")

    def test_dns_log_misses_cache(self):
        self.change("dns/observed.json", lambda r: r["lookups"][1].update(upstream_queries=1))
        with self.assertRaisesRegex(ValueError, "Cache"):
            verify.dns(self.root / "dns")

    def test_ttl_must_agree_with_packet(self):
        self.change("dns/observed.json", lambda r: r["lookups"][1].update(ttl=5))
        with self.assertRaisesRegex(ValueError, "TTL differs"):
            verify.dns(self.root / "dns")

    def test_filter_counter(self):
        self.change("linux/observed.json", lambda r: r["probes"][1].update(after=""))
        with self.assertRaisesRegex(ValueError, "one new drop"):
            verify.linux(self.root / "linux")

    def test_server_cannot_be_assumed_reachable(self):
        self.change("routing/observed.json", lambda r: r[3]["server_delta"].update(InEchos=0))
        with self.assertRaisesRegex(ValueError, "Server counters"):
            verify.routing(self.root / "routing")

    def test_missing_restore(self):
        self.change("routing/observed.json", lambda r: r[-1]["routes"]["pc"].clear())
        with self.assertRaisesRegex(ValueError, "not restored"):
            verify.routing(self.root / "routing")

    def test_model_disagreement(self):
        self.change("routing/model.json", lambda data: data["predictions"][3].update(passed=True))
        with self.assertRaisesRegex(ValueError, "disagree"):
            verify.routing(self.root / "routing")

    def test_netmiko_restoration(self):
        self.change("automation/observed.json", lambda r: r["restored"]["neighbors"].clear())
        with self.assertRaisesRegex(ValueError, "return to baseline"):
            verify.automation(self.root / "automation")

    def test_wrong_route(self):
        self.change("automation/observed.json", lambda r: r["withdrawn"]["routes"].clear())
        with self.assertRaisesRegex(ValueError, "Wrong route"):
            verify.automation(self.root / "automation")


if __name__ == "__main__":
    unittest.main()
