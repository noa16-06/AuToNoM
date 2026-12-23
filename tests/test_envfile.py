import tempfile
import unittest
from pathlib import Path

from autonom import envfile


class EnvFileTests(unittest.TestCase):
    def load(self, text):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / ".env").write_text(text)
            return envfile.load(Path(tmp) / ".env")

    def test_only_known_non_empty_settings(self):
        text = """# note
export OPENROUTER_API_KEY="sk-or-test"
AUTONOM_MODEL=openrouter/vendor/model
OPENAI_API_KEY=
PATH=/tmp/evil
"""
        self.assertEqual(self.load(text), {"OPENROUTER_API_KEY": "sk-or-test",
                                           "AUTONOM_MODEL": "openrouter/vendor/model"})

    def test_missing_file(self):
        self.assertEqual(envfile.load(Path("/nonexistent/.env")), {})

    def test_model_reference(self):
        self.assertEqual(envfile.model_ref("openrouter/vendor/model"),
                         {"providerID": "openrouter", "id": "vendor/model"})
        with self.assertRaises(ValueError):
            envfile.model_ref("model-only")


if __name__ == "__main__":
    unittest.main()
