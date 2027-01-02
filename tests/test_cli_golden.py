"""The golden vectors the Rust CLI's tests check (tests/fixtures/cli/) are what tools/gen_cli_golden.py records now."""
import importlib.machinery
import importlib.util
import os
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


class GoldenVectorsInSync(unittest.TestCase):
    def test_the_committed_golden_files_are_current(self):
        path = os.path.join(ROOT, "tools", "gen_cli_golden.py")
        loader = importlib.machinery.SourceFileLoader("gen_cli_golden", path)
        tool = importlib.util.module_from_spec(importlib.util.spec_from_loader("gen_cli_golden", loader))
        loader.exec_module(tool)
        for name, content in tool.generate().items():
            with open(os.path.join(tool.OUT, name), encoding="utf-8") as f:
                self.assertEqual(f.read(), content, f"run `python tools/gen_cli_golden.py`: {name} is out of date")


if __name__ == "__main__":
    unittest.main()
