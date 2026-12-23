"""Run the public Wiretap command against synthetic fixture data only."""
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

EXE = str(Path(sys.argv.pop(1)).resolve())


def run(*args):
    return subprocess.run(
        [EXE, *map(str, args)], capture_output=True, text=True, check=False,
        timeout=5,
    )


def header(order="<", nano=False, snaplen=65535, linktype=1, version=(2, 4)):
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    return struct.pack(order + "IHHIIII", magic, *version, 0, 0, snaplen, linktype)


def inspect(data, *args):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "offline capture.pcap"
        path.write_bytes(data)
        return run(*args, path)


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


class CaptureTests(unittest.TestCase):
    def test_classic_header_encodings(self):
        for order, endian in (("<", "little"), (">", "big")):
            for nano, precision in ((False, "microsecond"), (True, "nanosecond")):
                with self.subTest(order=order, nano=nano):
                    result = inspect(header(order, nano=nano, snaplen=1024))
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn(f"{endian}-endian | {precision} timestamps", result.stdout)
                    self.assertIn("snapshot 1024 bytes | link type 1", result.stdout)

    def test_empty_and_short_file_headers(self):
        for data in (b"", header()[:23]):
            result = inspect(data)
            self.assertEqual(result.returncode, 1)
            self.assertIn("Incomplete PCAP file header", result.stderr)

    def test_unsupported_format_or_version(self):
        bad = b"\x0a\x0d\x0d\x0a" + bytes(20)
        self.assertIn("Not a classic PCAP", inspect(bad).stderr)
        self.assertIn("Unsupported PCAP version", inspect(header(version=(2, 3))).stderr)

    def test_rejects_zero_snapshot_length(self):
        result = inspect(header(snaplen=0))
        self.assertEqual(result.returncode, 1)
        self.assertIn("Invalid PCAP capture length limit", result.stderr)

    def test_missing_capture_file(self):
        with tempfile.TemporaryDirectory() as directory:
            result = run(Path(directory) / "missing.pcap")
        self.assertEqual(result.returncode, 1)
        self.assertIn("Cannot open capture file", result.stderr)


if __name__ == "__main__":
    unittest.main()
