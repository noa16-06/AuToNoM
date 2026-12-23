import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from autonom import cli, tui


class CliTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        patcher = mock.patch.object(tui, "ROOT", self.root)
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_cli(self, *argv, answers=()):
        out = io.StringIO()
        with mock.patch("builtins.input", side_effect=list(answers)), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = cli.main(list(argv))
        return code, out.getvalue()

    def test_new_then_list(self):
        answers = ["ctf", "10.0.0.5", "", "", "", "yes"]
        self.assertEqual(self.run_cli("new", "box", answers=answers)[0], 0)
        self.assertRegex(self.run_cli("list")[1], r"box\s+ctf\s+authorized")

    def test_anything_but_yes_is_not_authorized(self):
        self.run_cli("new", "box", answers=["ctf", "", "", "", "", "y"])
        self.assertIn("not authorized", self.run_cli("list")[1])

    def test_unauthorized_workspace_is_not_opened(self):
        self.run_cli("new", "box", answers=["ctf", "", "", "", "", "no"])
        with mock.patch.object(tui, "session_for") as session:
            code, out = self.run_cli("open", "box")
        self.assertEqual(code, 1)
        self.assertIn("not authorized", out)
        session.assert_not_called()

    def test_bad_names(self):
        for argv in (("open", "missing"), ("edit", "../x"), ("new", "../x")):
            self.assertEqual(self.run_cli(*argv)[0], 1, argv)
        self.assertEqual(list(self.root.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
