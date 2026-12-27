"""Check that Wiretap PCAP files are classic PCAP that Wireshark tools read cleanly.

With tshark installed, run tshark -r on each file and require no warnings plus matching
packet counts and fields. Without tshark, verify the classic PCAP bytes directly.
Either way the checks run; nothing is skipped.
"""
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

WRITER = sys.argv.pop(1)
WIRETAP = sys.argv.pop(1)
TSHARK = shutil.which("tshark")

ETHERNET_FRAMES = [
    bytes.fromhex("ffffffffffff0200000000010806" "0001080006040001"),
    bytes.fromhex("0200000000020200000000010800" "4500001c0000000040110000"
                  "c0000201c63364029c40003500080000"),
]
RAW_IPV4 = [ETHERNET_FRAMES[1][14:]]


def read_classic(data):
    """Strict classic PCAP parse. Returns (snaplen, linktype, records)."""
    if len(data) < 24:
        raise AssertionError("file shorter than the 24-byte global header")
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        raise AssertionError("file is PCAPNG, not classic PCAP")
    if data[:4] != b"\xd4\xc3\xb2\xa1":
        raise AssertionError(f"unexpected magic bytes {data[:4].hex()}")
    major, minor, zone, sigfigs, snaplen, linktype = struct.unpack("<HHIIII", data[4:24])
    if (major, minor) != (2, 4):
        raise AssertionError(f"version {major}.{minor}, expected 2.4")
    if snaplen == 0:
        raise AssertionError("snaplen is zero")
    records = []
    offset = 24
    while offset < len(data):
        if len(data) - offset < 16:
            raise AssertionError("truncated 16-byte packet header")
        sec, usec, incl, orig = struct.unpack("<IIII", data[offset:offset + 16])
        offset += 16
        if usec >= 1_000_000:
            raise AssertionError("microsecond field out of range")
        if incl > orig or incl > snaplen:
            raise AssertionError("invalid captured length")
        if len(data) - offset < incl:
            raise AssertionError("truncated packet bytes")
        records.append((sec, usec, incl, orig, data[offset:offset + incl]))
        offset += incl
    return snaplen, linktype, records


class PcapFormat(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="wiretap-pcap-")

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def fixture(self, name, linktype):
        path = os.path.join(self.folder, name)
        subprocess.run([WRITER, "--write-fixture", path, str(linktype)], check=True)
        return path

    def check_with_tshark(self, path, expected):
        result = subprocess.run([TSHARK, "-r", path, "-T", "fields", "-e", "frame.number",
                                 "-e", "frame.time_epoch", "-e", "frame.cap_len", "-e", "frame.len"],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr.strip(), "", f"tshark warned: {result.stderr}")
        lines = [line for line in result.stdout.splitlines() if line.strip()]
        self.assertEqual(len(lines), len(expected))
        for line, (sec, usec, incl, orig, _) in zip(lines, expected):
            fields = line.split("\t")
            self.assertEqual(int(fields[2]), incl)
            self.assertEqual(int(fields[3]), orig)
            epoch = float(fields[1])
            self.assertAlmostEqual(epoch, sec + usec / 1_000_000, places=5)
        verbose = subprocess.run([TSHARK, "-r", path, "-V"], capture_output=True, text=True)
        self.assertEqual(verbose.returncode, 0, verbose.stderr)
        self.assertEqual(verbose.stderr.strip(), "", f"tshark warned: {verbose.stderr}")

    def check_file(self, path, linktype, frames):
        with open(path, "rb") as handle:
            data = handle.read()
        snaplen, stored_linktype, records = read_classic(data)
        self.assertEqual(stored_linktype, linktype)
        self.assertEqual(snaplen, 65535)
        self.assertEqual([record[4] for record in records], frames)
        for record, frame in zip(records, frames):
            self.assertEqual(record[2], len(frame))
            self.assertGreaterEqual(record[3], record[2])
        if TSHARK:
            self.check_with_tshark(path, records)
            print(f"tshark checked {os.path.basename(path)}: {len(records)} packets, no warnings")
        else:
            print(f"tshark not installed; byte-level classic PCAP check passed for "
                  f"{os.path.basename(path)}: {len(records)} packets, link type {linktype}")
        return records

    def test_ethernet_fixture(self):
        path = self.fixture("ethernet.pcap", 1)
        records = self.check_file(path, 1, ETHERNET_FRAMES)
        self.assertEqual([(r[0], r[1]) for r in records], [(1700000000, 123456), (1700000001, 654321)])

    def test_raw_ipv4_fixture(self):
        path = self.fixture("ipv4.pcap", 228)
        records = self.check_file(path, 228, RAW_IPV4)
        self.assertEqual([(r[0], r[1]) for r in records], [(1700000000, 42)])

    def test_wiretap_open_reads_written_files(self):
        for name, linktype, frames in (("ethernet.pcap", 1, ETHERNET_FRAMES), ("ipv4.pcap", 228, RAW_IPV4)):
            path = self.fixture(name, linktype)
            result = subprocess.run([WIRETAP, "open", path], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(f"link type {linktype}", result.stdout)
            self.assertIn(f"Packets read: {len(frames)}", result.stdout)

    def test_record_requires_authorization_and_destination(self):
        target = os.path.join(self.folder, "session.pcap")
        for args in (["record"], ["record", "lo", "--save", target], ["record", "lo", "--authorized"]):
            result = subprocess.run([WIRETAP] + args, capture_output=True, text=True)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertFalse(os.path.exists(target))


if __name__ == "__main__":
    print("tshark:", TSHARK if TSHARK else "not installed, using byte-level checks")
    unittest.main()
