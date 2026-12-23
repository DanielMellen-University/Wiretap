"""Run the interactive entry point in a PTY backed by a no-capture test build."""
import errno
import os
from pathlib import Path
import pty
import select
import subprocess
import sys
import time
import unittest

EXE = str(Path(sys.argv.pop(1)).resolve())


class PickerSmoke(unittest.TestCase):
    def exercise(self, final_key, term="xterm"):
        master, slave = pty.openpty()
        process = None
        transcript = bytearray()

        def expect(marker, start=0):
            stop = time.monotonic() + 5
            while marker not in transcript[start:]:
                remaining = stop - time.monotonic()
                if remaining <= 0 or not select.select([master], [], [], remaining)[0]:
                    self.fail(f"Missing {marker!r} in {bytes(transcript)!r}")
                try:
                    chunk = os.read(master, 4096)
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                    self.fail(f"PTY closed before {marker!r}: {bytes(transcript)!r}")
                if not chunk:
                    self.fail(f"Unexpected EOF: {bytes(transcript)!r}")
                transcript.extend(chunk)

        try:
            process = subprocess.Popen([EXE], stdin=slave, stdout=slave, stderr=slave,
                                       env={**os.environ, "TERM": term})
            os.close(slave)
            slave = None
            expect(b"> ")
            self.assertIn(b"Selecting does not start capture", transcript)
            self.assertIn(b"> 1. Ethernet (eth-test)", transcript)
            offset = len(transcript)
            os.write(master, b"\x1b[B")
            expect(b"> 2. Loopback (lo)", offset)
            os.write(master, b"\r")
            expect(b"Press Y to confirm permission and start")
            self.assertNotIn(b"Local view:", transcript)
            os.write(master, final_key)
            if final_key == b"q":
                expect(b"Cancelled. No capture started.")
                self.assertEqual(process.wait(timeout=5), 0)
                self.assertNotIn(b"Fixture build cannot open live capture", transcript)
            elif term == "dumb":
                expect(b"the live filter needs a terminal that supports screen updates")
                self.assertEqual(process.wait(timeout=5), 1)
                self.assertNotIn(b"Fixture build cannot open live capture", transcript)
                self.assertNotIn(b"\x1b[?1049h", transcript)
            else:
                expect(b"Fixture build cannot open live capture")
                self.assertEqual(process.wait(timeout=5), 1)
                self.assertIn(b"Time (s) | From | To | Protocol | Length | Summary", transcript)
                self.assertIn(b"\x1b[?1049l", transcript)
        finally:
            if process is not None and process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            if slave is not None:
                os.close(slave)
            os.close(master)

    def test_declining_after_enter_does_not_open_capture(self):
        self.exercise(b"q")

    def test_consent_reaches_only_the_fixture_capture_backend(self):
        self.exercise(b"y")


    def test_unsupported_screen_fails_before_fixture_capture(self):
        self.exercise(b"y", term="dumb")


if __name__ == "__main__":
    unittest.main()
