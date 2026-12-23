"""Run the public Wiretap command against synthetic fixture data only."""
from pathlib import Path
import subprocess
import sys
import unittest

EXE = str(Path(sys.argv.pop(1)).resolve())


def run(*args):
    return subprocess.run(
        [EXE, *map(str, args)], capture_output=True, text=True, check=False,
        timeout=5,
    )


class CommandTests(unittest.TestCase):
    def test_help(self):
        result = run("--help")
        self.assertEqual(result.returncode, 0)
        self.assertIn("Usage: wiretap", result.stdout)
        self.assertEqual(result.stderr, "")

    def test_version(self):
        self.assertEqual(run("--version").stdout.strip(), "Wiretap 0.1.0")

    def test_missing_arguments(self):
        result = run()
        self.assertEqual(result.returncode, 2)
        self.assertIn("Usage: wiretap", result.stderr)


if __name__ == "__main__":
    unittest.main()
