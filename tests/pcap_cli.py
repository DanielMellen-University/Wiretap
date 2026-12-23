"""Save and reopen only generated offline PCAP fixtures via the real executable."""
from pathlib import Path
import struct
import tempfile
import unittest

from check import ethernet, header, ipv4, record, run, udp


class PcapCli(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="wiretap offline ")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.source = self.root / "source capture.pcap"
        self.dest = self.root / "new capture.pcap"

    def save(self, *args):
        return run("save", "--authorized", self.source, self.dest, *args)

    def assert_no_stage(self):
        self.assertEqual(list(self.root.glob(".wiretap-*")), [])

    def test_requires_consent_and_explicit_paths(self):
        for args in ((), (self.source, self.dest), ("--authorized", self.source),
                     ("--authorized", "-", self.dest), ("--authorized", self.source, "-"),
                     ("--authorized", "--interface", self.dest)):
            with self.subTest(args=args):
                result = run("save", *args)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertFalse(self.dest.exists())
                self.assert_no_stage()

    def test_big_endian_nanoseconds_export_with_exact_packet_bytes(self):
        link = 0x24000001
        body = ethernet(ipv4(udp(b"opaque fixture body"))) + b"\x00\x00\xc0\x0a"
        # Legacy global fields are ignored on input and normalized to zero.
        before = struct.pack(">IHHIIII", 0xA1B23C4D, 2, 4, 17, 42, 4096, link)
        before += record(body, order=">", seconds=12345, fraction=987654321, original=len(body) + 4)
        self.source.write_bytes(before)
        result = self.save()
        self.assertEqual(result.returncode, 0, result.stderr)
        after = self.dest.read_bytes()
        self.assertEqual(struct.unpack_from("<IHHIIII", after),
                         (0xA1B23C4D, 2, 4, 0, 0, 4096, link))
        self.assertEqual(struct.unpack_from("<IIII", after, 24),
                         (12345, 987654321, len(body), len(body) + 4))
        self.assertEqual(after[40:], body)
        self.assertIn("Saved 1 records", result.stdout)
        self.assertNotIn("opaque", result.stdout + result.stderr)
        self.assertEqual(self.source.read_bytes(), before)
        self.assert_no_stage()

    def test_open_roundtrip_keeps_order_timestamps_and_metadata(self):
        packets = (ethernet(ipv4(udp(b"first synthetic packet", destination=4444))),
                   ethernet(ipv4(udp(b"second synthetic packet", destination=5555))))
        self.source.write_bytes(header() + b"".join(
            record(packet, seconds=8 - i, fraction=900000 + i)
            for i, packet in enumerate(packets)
        ))
        saved = self.save()
        self.assertEqual(saved.returncode, 0, saved.stderr)
        first = run("open", self.source)
        second = run("open", self.dest)
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(first.stdout, second.stdout)
        self.assertEqual(self.source.read_bytes(), self.dest.read_bytes())
        self.assertIn("1 | 8.900000 s", second.stdout)
        self.assertIn("2 | 7.900001 s", second.stdout)
        self.assertIn("UDP 41000 -> 4444", second.stdout)
        self.assertNotIn("synthetic packet", second.stdout + second.stderr)

    def test_will_not_replace_a_file_or_the_input(self):
        self.source.write_bytes(header())
        self.dest.write_bytes(b"existing fixture")
        for destination, before in ((self.dest, b"existing fixture"), (self.source, header())):
            result = run("save", "--authorized", self.source, destination)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("already exists", result.stderr)
            self.assertEqual(destination.read_bytes(), before)
        self.assert_no_stage()


if __name__ == "__main__":
    unittest.main()
