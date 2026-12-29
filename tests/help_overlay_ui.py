"""Synthetic-terminal tests for the ? help overlay (WT-011).

Covers modal blocking (hidden save and conversation/detail actions),
the fitted bottom key bar, and narrow terminal widths. Saved synthetic
PCAP files and the no-socket live fixture only; no real capture.
"""
import fcntl
import os
import pathlib
import pty
import select
import struct
import subprocess
import sys
import tempfile
import termios
import time

from conversation_cli import pcap, tcp

WIRETAP = sys.argv[1]
FIXTURE = sys.argv[2]


class Term:
    def __init__(self, argv, rows=24, cols=40):
        self.master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        self.proc = subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave,
                                     env={**os.environ, "TERM": "xterm"})
        os.close(slave)
        self.buf = bytearray()

    def wait(self, token, after=0):
        stop = time.monotonic() + 8
        while self.buf.find(token, after) < 0:
            delay = stop - time.monotonic()
            if delay <= 0 or not select.select([self.master], [], [], delay)[0]:
                raise AssertionError((token, bytes(self.buf[after:])[-2000:]))
            self.buf.extend(os.read(self.master, 65536))
        return self.buf.find(token, after)

    def send(self, keys):
        os.write(self.master, keys)

    def mark(self):
        # Drain briefly so the mark sits after the current frame.
        while select.select([self.master], [], [], 0.2)[0]:
            self.buf.extend(os.read(self.master, 65536))
        return len(self.buf)

    def close(self):
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait(timeout=5)
        os.close(self.master)


def sample(directory):
    path = pathlib.Path(directory) / "overlay.pcap"
    path.write_bytes(pcap([
        (2, 4, tcp(1, 2, 31000, 80, 0x18, b"GET / HTTP/1.1\r\n")),
        (3, 4, tcp(2, 1, 80, 31000, 0x18, b"HTTP/1.1 200 OK\r\n")),
    ]))
    return str(path)


def test_conversation_modal(path):
    term = Term([WIRETAP, "--follow", path], cols=40)
    try:
        term.wait(b"Saved packet conversations")
        term.wait(b"> #1")
        term.send(b"?")
        term.wait(b"Wiretap help")
        at = term.mark()
        # Hidden keys: follow, cursor, saved text must not act.
        term.send(b"\r")
        term.send(b"\x1b[B")
        term.send(b" ")
        time.sleep(0.5)
        tail = bytes(term.buf[at:])
        assert b"Following conversation" not in tail, tail
        term.send(b"\x1b")
        term.wait(b"Saved packet conversations", at)
        term.wait(b"> #1", at)
        term.send(b"q")
        assert term.proc.wait(timeout=5) == 0
    finally:
        term.close()


def test_detail_modal_narrow(path):
    term = Term([WIRETAP, "--detail-view", path], cols=40)
    try:
        term.wait(b"Packet detail view")
        # Narrow bar is fitted, not the full 80-column text.
        term.mark()
        assert b"next/previous packet   ? Help   Q Quit" not in bytes(term.buf)
        term.send(b"?")
        term.wait(b"Wiretap help")
        at = term.mark()
        term.send(b"n")
        term.send(b"\x1b[B")
        term.send(b" ")
        time.sleep(0.5)
        assert b"packet 2 of" not in bytes(term.buf[at:])
        term.send(b"\x1b")
        term.wait(b"Raw bytes", at)
        term.send(b"n")
        term.wait(b"packet 2 of 2", at)
        term.send(b"q")
        assert term.proc.wait(timeout=5) == 0
    finally:
        term.close()


def test_live_save_blocked():
    term = Term([FIXTURE], cols=100)
    try:
        term.wait(b"> 1. Ethernet")
        term.send(b"\r")
        term.wait(b"Press Y to confirm permission and start")
        term.send(b"Y")
        term.wait(b"Matched ")
        term.send(b"?")
        term.wait(b"Wiretap help")
        at = term.mark()
        # Hidden keys: save, bandwidth, pause must not act.
        term.send(b"w")
        term.send(b"B")
        term.send(b" ")
        time.sleep(0.5)
        tail = bytes(term.buf[at:])
        assert b"Save requested" not in tail, tail
        assert b"Bandwidth totals" not in tail, tail
        term.send(b"\x1b")
        term.wait(b"Matched ", at)
        term.send(b"q")
        term.wait(b"Capture ended.", at)
        assert term.proc.wait(timeout=8) == 0
        assert b"Enter a new file name" not in bytes(term.buf)
    finally:
        term.close()


def main():
    with tempfile.TemporaryDirectory() as directory:
        path = sample(directory)
        test_conversation_modal(path)
        test_detail_modal_narrow(path)
    test_live_save_blocked()
    print("help overlay synthetic-terminal checks passed")


if __name__ == "__main__":
    main()
