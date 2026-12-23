import json
import tempfile
import unittest
from pathlib import Path

from recon_server.server import handle
from recon_server.tools import Recon


class ServerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name) / "demo"
        self.dir.mkdir()
        self.write("authorized: yes\nallow: *.example.com\ndeny: admin.example.com\n")
        self.calls, self.output = [], b""
        self.recon = Recon(tmp.name, run=self.fake_run)

    def write(self, text):
        (self.dir / "scope.txt").write_text(text)

    def fake_run(self, argv, timeout):
        if "-l" in argv:
            self.listed = Path(argv[argv.index("-l") + 1]).read_text().split()
        self.calls.append(argv)
        return self.output, ""

    def call(self, name, **arguments):
        reply = handle(self.recon, {"id": 1, "method": "tools/call", "params": {
            "name": name, "arguments": {"target": "demo", **arguments}}})["result"]
        text = reply["content"][0]["text"]
        return reply["isError"], text if reply["isError"] else json.loads(text)

    def test_refusals_run_nothing(self):
        for name, args in (("scan", {"url": "https://admin.example.com"}),
                           ("fuzz", {"url": "evil.test"}),
                           ("probe", {"hosts": ["evil.test"]}),
                           ("subdomains", {"domain": "evil.test"}),
                           ("_load", {})):
            self.assertTrue(self.call(name, **args)[0], name)
        self.write("authorized: no\nallow: *.example.com\n")
        self.assertTrue(self.call("scan", url="a.example.com")[0])
        self.assertEqual(self.calls, [])

    def test_probe_sends_only_in_scope_hosts(self):
        error, result = self.call(
            "probe", hosts=["a.example.com", "admin.example.com", "evil.test"])
        self.assertFalse(error)
        self.assertEqual(self.listed, ["a.example.com"])
        self.assertEqual(len(result["refused"]), 2)

    def test_scan_limits_and_raw_output(self):
        self.output = b'{"template-id": "t"}\n'
        error, result = self.call("scan", url="https://a.example.com/x")
        self.assertFalse(error)
        argv = self.calls[0]
        self.assertEqual(argv[argv.index("-rl") + 1], "5")
        for flag in ("-ni", "-dr", "-etags"):
            self.assertIn(flag, argv)
        saved = self.dir / "raw" / Path(result["raw_file"]).name
        self.assertEqual(saved.read_bytes(), self.output)

    def test_subdomains_split_by_scope(self):
        self.output = b'{"host":"a.example.com"}\n{"host":"admin.example.com"}\n'
        _, result = self.call("subdomains", domain="example.com")
        self.assertEqual(result["in_scope"], ["a.example.com"])
        self.assertEqual(result["out_of_scope_discovered"], ["admin.example.com"])


if __name__ == "__main__":
    unittest.main()
