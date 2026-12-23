"""Exercise the authorized picker and terminal filter with a no-socket fixture."""
import errno
import os
import pty
import select
import subprocess
import sys
import time
import unittest

EXE = sys.argv.pop(1)
CLEAR = b"\x1b[H\x1b[2J"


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
        start = len(self.transcript)
        os.write(self.master, keys)
        return start

    def read_more(self, deadline):
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([self.master], [], [], remaining)[0]:
            raise AssertionError(f"Timed out:\n{bytes(self.transcript)!r}")
        try:
            part = os.read(self.master, 65536)
        except OSError as exc:
            if exc.errno != errno.EIO:
                raise
            part = b""
        if not part:
            raise AssertionError(f"Terminal closed:\n{bytes(self.transcript)!r}")
        self.transcript.extend(part)

    def expect(self, marker, after=0):
        deadline = time.monotonic() + 6
        while self.transcript.find(marker, after) < 0:
            self.read_more(deadline)

    def screen(self, *markers, after=0):
        deadline = time.monotonic() + 6
        while True:
            screens = bytes(self.transcript[after:]).split(CLEAR)[1:]
            for screen in screens:
                if all(marker in screen for marker in markers) and b".\r\n" in screen.rsplit(b"Matched ", 1)[-1]:
                    return screen
            self.read_more(deadline)

    def authorize(self):
        self.expect(b"> 1. Ethernet")
        self.send(b"\r")
        self.expect(b"Press Y to confirm permission and start")
        assert b"Local view:" not in self.transcript
        self.send(b"y")


class FilterUI(unittest.TestCase):
    def test_filter_refilters_history_and_applies_to_new_incoming_rows(self):
        with ScriptedTerminal() as console:
            console.authorize()
            visible = console.screen(b"Filter: (none)", b"Matched 2 of 2 recent rows.")
            self.assertIn(b"198.51.100.11", visible)
            self.assertIn(b"198.51.100.12", visible)
            start = console.send(b"/dns\r")
            visible = console.screen(b"Filter: dns\r\n", b"Matched 1 of 2 recent rows.", after=start)
            self.assertIn(b"198.51.100.11", visible)
            self.assertNotIn(b"198.51.100.12", visible)
            incoming = console.screen(b"Filter: dns\r\n", b"Matched 2 of 4 recent rows.", after=start)
            self.assertIn(b"198.51.100.13", incoming)
            self.assertNotIn(b"198.51.100.14", incoming)
            start = console.send(b"\x1b")
            cleared = console.screen(b"Filter: (none)", b"Matched 4 of 4 recent rows.", after=start)
            self.assertIn(b"198.51.100.14", cleared)
            console.send(b"q")
            console.expect(b"\x1b[?1049l")
            self.assertEqual(console.process.wait(timeout=5), 0)


    def test_invalid_edit_keeps_active_filter_and_shows_a_valid_example(self):
        with ScriptedTerminal() as console:
            console.authorize()
            console.screen(b"Matched 2 of 2 recent rows.")
            start = console.send(b"/tcp port 443 198.51.100.12\r")
            selected = console.screen(b"Filter: tcp port 443 198.51.100.12",
                                      b"Matched 1 of 2 recent rows.", after=start)
            self.assertIn(b"198.51.100.12", selected)
            self.assertNotIn(b"198.51.100.11", selected)
            start = console.send(b"/ wrong\r")
            invalid = console.screen(b"Try: dns, 192.168.1.5, or tcp port 443.",
                                     b"Filter: tcp port 443 198.51.100.12",
                                     b"Matched 1 of 2 recent rows.", after=start)
            self.assertIn(b"198.51.100.12", invalid)
            start = console.send(b"\x1b")
            console.screen(b"Filter: (none)", b"Matched 2 of 2 recent rows.", after=start)
            start = console.send(b"/port 5656\r")
            console.screen(b"No recent packets match the active filter.",
                           b"Matched 0 of 2 recent rows.", after=start)
            console.send(b"q")
            console.expect(b"\x1b[?1049l")
            self.assertEqual(console.process.wait(timeout=5), 0)


    def test_review_is_keyboard_only_and_pause_does_not_keep_new_rows(self):
        with ScriptedTerminal() as console:
            console.authorize()
            console.screen(b"Matched 2 of 2 recent rows.")
            start = console.send(b" ")
            console.screen(b"Paused: new packets are not kept.", b"Matched 2 of 2 recent rows.", after=start)
            console.screen(b"Capture stopped. Review recent headers", b"Matched 2 of 2 recent rows.",
                           after=start)
            # A fast paste and backspace burst must not shorten the wall-clock review.
            # Use control bytes that do not create packet history or change the filter.
            start = console.send(b"/" + b"x\x7f" * 85 + b"dns\r")
            reviewed = console.screen(b"Capture stopped. Review recent headers", b"Filter: dns",
                                      b"Matched 1 of 2 recent rows.", after=start)
            self.assertIn(b"198.51.100.11", reviewed)
            for not_retained in (b"198.51.100.13", b"198.51.100.14", b"198.51.100.15"):
                self.assertNotIn(not_retained, reviewed)
            console.send(b"q")
            console.expect(b"Skipped while paused: 3.")
            self.assertEqual(console.process.wait(timeout=5), 0)


if __name__ == "__main__":
    unittest.main()
