import json
import tempfile
import unittest
from pathlib import Path

from autonom import workspaces
from autonom.opencode import session_for
from recon_server.scope import ScopeError


class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_create_and_list(self):
        workspaces.create(self.root, "box", "ctf", allow="10.0.0.5", authorized=True)
        workspaces.create(self.root, "acme", "bounty", allow="*.acme.test")
        listed = {w.name: (w.kind, w.status) for w in workspaces.list_workspaces(self.root)}
        self.assertEqual(listed, {"box": ("ctf", "authorized"),
                                  "acme": ("bounty", "not authorized")})

    def test_bad_input_leaves_nothing(self):
        for kwargs in ({"name": "../x", "kind": "ctf"},
                       {"name": "a", "kind": "pentest"},
                       {"name": "a", "kind": "ctf", "allow": "a.test/path"},
                       {"name": "a", "kind": "ctf", "notes": "x\nauthorized: yes"}):
            with self.assertRaises(ScopeError, msg=kwargs):
                workspaces.create(self.root, **kwargs)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_session_is_created_then_reused(self):
        workspaces.create(self.root, "box", "ctf", authorized=True)
        item = workspaces.describe(self.root, "box")
        calls = []

        def api(project, operation, *args):
            calls.append((operation, args))
            return 0, '{"data": {"id": "ses_1"}}'

        for _ in range(2):
            self.assertEqual(session_for(self.root, self.root / "box", item, api), "ses_1")
        self.assertEqual([c[0] for c in calls],
                         ["session.create", "session.synthetic", "session.get"])
        self.assertEqual(json.loads(calls[0][1][1])["agent"], "ctf")
        self.assertFalse(json.loads(calls[1][1][3])["resume"])


if __name__ == "__main__":
    unittest.main()
