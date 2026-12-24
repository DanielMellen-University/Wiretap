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

    def test_raw_flag_refuses_redirected_input_and_output_before_opening(self):
        result = run("--inspect-record", 1, "--show-bytes", "does-not-exist.pcap")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("interactive terminal input and output", result.stderr)
        self.assertNotIn("Cannot open", result.stderr)

    def interactive_raw(self, fixture, answer, field=3, expect_raw=True, rows=None, term="xterm"):
        import errno
        import os
        import pty
        import select
        import termios
        import time

        master, slave = pty.openpty()
        child = None
        output = bytearray()

        def read_chunk():
            try:
                return os.read(master, 4096)
            except OSError as exc:
                if exc.errno != errno.EIO:
                    raise
                return b""

        def wait_for(needle):
            deadline = time.monotonic() + 5
            while needle not in output:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([master], [], [], remaining)[0]:
                    self.fail(f"Did not observe {needle!r} from synthetic detail terminal")
                received = read_chunk()
                if not received:
                    self.fail(f"Synthetic detail terminal ended before {needle!r}")
                output.extend(received)

        try:
            if rows is not None:
                import fcntl
                fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, 80, 0, 0))
            original_mode = termios.tcgetattr(slave)
            env = dict(os.environ)
            if term is None:
                env.pop("TERM", None)
            else:
                env["TERM"] = term
            child = subprocess.Popen(
                [EXE, "--inspect-record", "1", "--show-bytes", "--field", str(field), str(fixture)],
                stdin=slave, stdout=slave, stderr=slave, env=env)
            wait_for(b"Press Y to show")
            self.assertNotIn(b"Raw bytes |", output)
            os.write(master, answer)
            if expect_raw:
                wait_for(b"Q, Esc, or Enter closes this view.")
                os.write(master, b"q")
            rc = child.wait(timeout=6)
            self.assertEqual(termios.tcgetattr(slave), original_mode)
            while select.select([master], [], [], 0)[0]:
                received = read_chunk()
                if not received:
                    break
                output.extend(received)
            return rc, bytes(output)
        finally:
            if child is not None and child.poll() is None:
                child.kill()
                child.wait(timeout=5)
            if slave is not None:
                os.close(slave)
            os.close(master)

    @unittest.skipUnless(sys.platform.startswith("linux"), "requires a POSIX PTY")
    def test_declining_confirmation_does_not_fetch_or_display_raw_bytes(self):
        result, output = self.interactive_raw("not-opened.pcap", b"q", expect_raw=False)
        self.assertEqual(result, 0)
        self.assertIn(b"Raw bytes were not shown", output)
        self.assertNotIn(b"Cannot open", output)
        self.assertNotIn(b"Raw bytes |", output)

    @unittest.skipUnless(sys.platform.startswith("linux"), "requires a POSIX PTY")
    def test_positive_consent_highlights_selected_span_and_contains_raw_to_alt_screen(self):
        fixture = self.fixture(pcap_header() + record(ethernet(b"A\x1b\x7f\x80Z", b"\x88\xb5")))
        result, output = self.interactive_raw(fixture, b"y")
        self.assertEqual(result, 0)
        start = output.index(b"\x1b[?1049h")
        end = output.index(b"\x1b[?1049l")
        body = output[start:end]
        self.assertIn(b"[88][B5]", body)
        self.assertIn(b"41  1B  7F  80  5A", body)
        self.assertIn(b"A...Z", body)
        self.assertNotIn(b"Raw bytes |", output[:start] + output[end:])
        self.assertIn(b"*03 EtherType:", output[end:])

    def test_total_fetch_budget_is_cumulative_and_stops_before_the_next_body(self):
        body = bytes(65536)
        fixture = self.fixture(pcap_header(snaplen=200000) + record(body) * 16 +
                               record(b"", captured=1, original=1))
        result = run("--inspect-record", 17, fixture)
        self.assertEqual(result.returncode, 1)
        self.assertIn("Packet 17: Offline detail fetch limit", result.stderr)
        self.assertNotIn("Incomplete packet bytes", result.stderr)
        self.assertEqual(result.stdout, "")

    @unittest.skipUnless(sys.platform.startswith("linux"), "requires a POSIX PTY")
    def test_small_viewport_clips_raw_bytes_without_scrolling(self):
        fixture = self.fixture(pcap_header() + record(ethernet(bytes(100), b"\x88\xb5")))
        result, output = self.interactive_raw(fixture, b"y", rows=10)
        self.assertEqual(result, 0)
        self.assertIn(b"showing 36 of 114 saved bytes", output)
        self.assertNotIn(b"0024  ", output)

    @unittest.skipUnless(sys.platform.startswith("linux"), "requires a POSIX PTY")
    def test_without_temporary_screen_no_saved_file_is_opened_even_after_yes(self):
        for term in (None, "", "dumb", "vt100", "linux", "xterm-unknown"):
            with self.subTest(term=term):
                result, output = self.interactive_raw("not-opened.pcap", b"y", expect_raw=False, term=term)
                self.assertEqual(result, 2)
                self.assertIn(b"Press Y to show", output)
                self.assertIn(b"cannot provide a temporary raw byte screen", output)
                self.assertNotIn(b"Cannot open", output)
                self.assertNotIn(b"Raw bytes |", output)
                self.assertNotIn(b"\x1b[?1049h", output)

    @unittest.skipUnless(sys.platform.startswith("linux"), "requires two POSIX PTYs")
    def test_split_terminals_are_refused_before_consent_and_file_access(self):
        import os
        import pty
        import termios

        source, source_device = pty.openpty()
        sink, sink_device = pty.openpty()
        original_input_mode = termios.tcgetattr(source_device)
        try:
            result = subprocess.run(
                [EXE, "--inspect-record", "1", "--show-bytes", "not-opened.pcap"],
                stdin=source_device, stdout=sink_device, stderr=subprocess.PIPE,
                text=True, timeout=5, check=False, env={**os.environ, "TERM": "xterm"})
            self.assertEqual(result.returncode, 2)
            self.assertIn("interactive terminal input and output", result.stderr)
            self.assertNotIn("Cannot open", result.stderr)
            self.assertEqual(termios.tcgetattr(source_device), original_input_mode)
        finally:
            for descriptor in (source, source_device, sink, sink_device):
                os.close(descriptor)

    @unittest.skipUnless(sys.platform.startswith("linux"), "requires a POSIX PTY")
    def test_recognized_color_terminal_can_show_the_synthetic_prefix(self):
        fixture = self.fixture(pcap_header() + record(ethernet(b"fixture", b"\x88\xb5")))
        result, output = self.interactive_raw(fixture, b"y", term="xterm-256color")
        self.assertEqual(result, 0)
        self.assertIn(b"Raw bytes |", output)
        self.assertIn(b"[88][B5]", output)


if __name__ == "__main__":
    unittest.main(verbosity=2)
