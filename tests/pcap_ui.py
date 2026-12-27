"""Save the current live session from the TUI using a no-socket capture fixture."""
import errno
import os
import pty
import select
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest

EXE = sys.argv.pop(1)
WIRETAP = sys.argv.pop(1)


class ScriptedTerminal:
    def __enter__(self):
        self.master, slave = pty.openpty()
        self.transcript = bytearray()
        try:
            self.process = subprocess.Popen([EXE], stdin=slave, stdout=slave, stderr=slave,
                                            env={**os.environ, "TERM": "xterm"})
        finally:
            os.close(slave)
        return self

    def __exit__(self, *_):
        if self.process.poll() is None:
            self.process.kill()
        self.process.wait(timeout=5)
        os.close(self.master)

    def send(self, keys):
        os.write(self.master, keys)

    def expect(self, marker, after=0):
        deadline = time.monotonic() + 8
        while self.transcript.find(marker, after) < 0:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([self.master], [], [], remaining)[0]:
                raise AssertionError(f"Timed out waiting for {marker!r}:\n{bytes(self.transcript)!r}")
            try:
                part = os.read(self.master, 65536)
            except OSError as exc:
                if exc.errno != errno.EIO:
                    raise
                part = b""
            if not part:
                raise AssertionError(f"Terminal closed:\n{bytes(self.transcript)!r}")
            self.transcript.extend(part)

    def authorize(self):
        self.expect(b"> 1. Ethernet")
        self.send(b"\r")
        self.expect(b"Press Y to confirm permission and start")
        self.send(b"Y")


def classic_records(path):
    with open(path, "rb") as handle:
        data = handle.read()
    assert data[:4] == b"\xd4\xc3\xb2\xa1", data[:4]
    assert struct.unpack("<HH", data[4:8]) == (2, 4)
    linktype = struct.unpack("<I", data[20:24])[0]
    records = []
    offset = 24
    while offset < len(data):
        sec, usec, incl, orig = struct.unpack("<IIII", data[offset:offset + 16])
        records.append((sec, usec, incl, orig, data[offset + 16:offset + 16 + incl]))
        offset += 16 + incl
    return linktype, records


class SessionSave(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="wiretap-session-")

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def test_w_saves_the_captured_session(self):
        target = os.path.join(self.folder, "session.pcap")
        with ScriptedTerminal() as console:
            console.authorize()
            console.expect(b"W Save")
            console.expect(b"Matched ")
            time.sleep(0.5)
            console.send(b"w")
            console.expect(b"Save requested")
            console.send(b"q")
            console.expect(b"Enter a new file name")
            console.send(target.encode() + b"\n")
            console.expect(b"Saved ")
            self.assertEqual(console.process.wait(timeout=8), 0)
            self.assertIn(b"packets to", bytes(console.transcript))
        linktype, records = classic_records(target)
        self.assertEqual(linktype, 228)
        self.assertGreaterEqual(len(records), 2)
        for sec, usec, incl, orig, body in records:
            self.assertGreater(sec, 1700000000)
            self.assertLess(usec, 1000000)
            self.assertEqual(incl, len(body))
            self.assertEqual(orig, incl)
            self.assertEqual(body[0] >> 4, 4)
        opened = subprocess.run([WIRETAP, "open", target], capture_output=True, text=True)
        self.assertEqual(opened.returncode, 0, opened.stderr)
        self.assertIn(f"Packets read: {len(records)}", opened.stdout)
        self.assertIn("link type 228", opened.stdout)

    def test_quit_without_w_does_not_prompt_or_save(self):
        with ScriptedTerminal() as console:
            console.authorize()
            console.expect(b"Matched ")
            console.send(b"q")
            console.expect(b"Capture ended.")
            self.assertEqual(console.process.wait(timeout=8), 0)
            self.assertNotIn(b"Enter a new file name", bytes(console.transcript))
        self.assertEqual(os.listdir(self.folder), [])

    def test_blank_name_skips_saving(self):
        with ScriptedTerminal() as console:
            console.authorize()
            console.expect(b"Matched ")
            console.send(b"W")
            console.expect(b"Save requested")
            console.send(b"q")
            console.expect(b"Enter a new file name")
            console.send(b"\n")
            console.expect(b"Session not saved.")
            self.assertEqual(console.process.wait(timeout=8), 0)
        self.assertEqual(os.listdir(self.folder), [])


if __name__ == "__main__":
    unittest.main()
