"""Exercise the exact saved inspector CLI on generated, non-network fixtures."""
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

EXE = str(Path(sys.argv.pop(1)).resolve())


def pcap_header(linktype=1, snaplen=65535):
    return struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, snaplen, linktype)


def record(frame, original=None, captured=None):
    return struct.pack("<IIII", 1, 0,
                       len(frame) if captured is None else captured,
                       len(frame) if original is None else original) + frame


def ethernet(body=b"", tail=b"\x08\x00"):
    return bytes.fromhex("020000000002020000000001") + tail + body


def run(*args):
    return subprocess.run([EXE, *map(str, args)], stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, timeout=6, check=False)


class SavedPacketDetail(unittest.TestCase):
    def fixture(self, content):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        saved = Path(directory.name) / "synthetic capture.pcap"
        saved.write_bytes(content)
        return saved

    def test_second_record_snapshot_reports_the_exact_cut(self):
        fixture = self.fixture(pcap_header() + record(ethernet(tail=b"\x88\xb5")) +
                               record(ethernet(tail=b"\x08"), original=16))
        result = run("--inspect-record", 2, "--field", 3, fixture)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [
            "Packet 2 | captured 13 / original 16 bytes | link type 1",
            "Capture cut at byte 13; 3 original bytes were not saved.",
            "Ethernet (byte 0)",
            "   01 Destination MAC: 02:00:00:00:00:02 | The hardware address the frame was sent to on this link. | bytes [0,6)",
            "   02 Source MAC: 02:00:00:00:00:01 | The hardware address that sent the frame on this link. | bytes [6,12)",
            "  *03 EtherType: not available | Identifies the format of the next header or the VLAN tag. | bytes [12,13)",
            "Note at byte 13: Truncated Ethernet header.",
        ])
        self.assertEqual(result.stderr, "")

    def test_default_output_does_not_copy_or_print_payload_or_next_record(self):
        secret = b"synthetic-private-marker"
        fixture = self.fixture(pcap_header() + record(ethernet(secret, b"\x88\xb5")) +
                               b"incomplete next record")
        result = run("--inspect-record", 1, fixture)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(secret.decode(), result.stdout)
        self.assertNotIn("Raw bytes", result.stdout)
        self.assertNotIn("incomplete next", result.stderr)

    def test_corrupt_storage_is_not_reported_as_a_valid_truncated_capture(self):
        fixture = self.fixture(pcap_header() + record(b"short", captured=14, original=14))
        result = run("--inspect-record", 1, fixture)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("Packet 1: Incomplete packet bytes", result.stderr)

    def test_fetch_limit_refuses_an_oversized_body_before_reading_it(self):
        fixture = self.fixture(pcap_header(snaplen=200000) +
                               record(b"", captured=65537, original=65537))
        result = run("--inspect-record", 1, fixture)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("fetch limit", result.stderr)
        self.assertNotIn("Incomplete packet bytes", result.stderr)

    def test_invalid_selection_and_live_consent_flag_never_fall_through(self):
        fixture = self.fixture(pcap_header() + record(ethernet(tail=b"\x88\xb5")))
        for args in ((0, fixture), (1025, fixture), (4294967296, fixture),
                     (1, "--field", 4, fixture), (1, "--authorized", fixture)):
            with self.subTest(args=args):
                result = run("--inspect-record", *args)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main(verbosity=2)
