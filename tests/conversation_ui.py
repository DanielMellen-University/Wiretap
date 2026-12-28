"""Linux PTY proof for the real offline-only follow command."""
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


def wait_for(master, *tokens):
    output = bytearray()
    stop = time.monotonic() + 5
    while any(token not in output for token in tokens):
        delay = stop - time.monotonic()
        if delay <= 0 or not select.select([master], [], [], delay)[0]:
            raise AssertionError((tokens, bytes(output)))
        output.extend(os.read(master, 65536))
    return bytes(output)


def main(binary):
    with tempfile.TemporaryDirectory() as directory:
        path = pathlib.Path(directory) / "keyboard.pcap"
        path.write_bytes(pcap([
            (2, 4, tcp(1, 2, 31000, 80, 0x18, b"GET /private-sentinel HTTP/1.1\r\n")),
            (3, 4, tcp(2, 1, 80, 31000, 0x18, b"HTTP/1.1 200 private reason\r\n")),
            (1, 4, tcp(1, 2, 31000, 80, 0x10, b"bad\x1b[8;8H-data")),
        ]))
        master, slave = pty.openpty()
        proc = None
        try:
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 100, 0, 0))
            before = termios.tcgetattr(slave)
            proc = subprocess.Popen([binary, "--follow", str(path)], stdin=slave, stdout=slave,
                                    stderr=slave, env={**os.environ, "TERM": "xterm"})
            catalog = wait_for(master, b"Saved packet conversations", b"#3", b"Keys: Up/Down Select")
            assert b"> #1" in catalog
            os.write(master, b"\x1b[B")
            wait_for(master, b"> #2", b"#3")
            os.write(master, b"\r")
            first = wait_for(master, b"Following conversation | 3 packets", b"#2", b"Keys: Up/Down Scroll")
            assert first.index(b"#3") < first.index(b"#1") < first.index(b"#2")
            assert b"target hidden" not in first
            # Replace the path after indexing: the already-open file is the only
            # source the in-progress review may use for its preview.
            path.rename(path.with_suffix(".original"))
            path.write_bytes(b"replacement file")
            os.write(master, b" ")
            visible = wait_for(master, b"GET [target hidden] HTTP/1.1", b"HTTP/1.1 200 [reason hidden]",
                               b"[Non-text or unrecognized payload hidden]")
            assert all(secret not in visible for secret in
                       (b"private-sentinel", b"private reason", b"\x1b[8;8H"))
            os.write(master, b"\x1b")
            wait_for(master, b"Saved packet conversations", b"> #2", b"#3")
            os.write(master, b"\r")
            again = wait_for(master, b"Following conversation", b"#2")
            assert b"target hidden" not in again
            os.write(master, b"q")
            wait_for(master, b"\x1b[?1049l")
            assert proc.wait(timeout=5) == 0
            assert termios.tcgetattr(slave) == before
        finally:
            if proc is not None and proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            os.close(slave)
            os.close(master)


if __name__ == "__main__":
    main(sys.argv[1])
