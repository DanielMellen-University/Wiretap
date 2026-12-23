"""Use the real consent and terminal UI, with a socket-free header fixture."""
import fcntl
import os
import pty
import struct
import subprocess
import sys
import termios

from conversation_ui import wait_for


def exercise(binary, allow):
    master, slave = pty.openpty()
    process = None
    try:
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 100, 0, 0))
        process = subprocess.Popen([binary], stdin=slave, stdout=slave, stderr=slave,
                                   env={**os.environ, "TERM": "xterm"})
        wait_for(master, b"> 1. Ethernet")
        os.write(master, b"\r")
        consent = wait_for(master, b"Press Y to confirm permission and start")
        assert b"Bandwidth totals" not in consent
        if not allow:
            os.write(master, b"q")
            denied = wait_for(master, b"Cancelled. No capture started.")
            assert b"Bandwidth totals" not in denied
            assert process.wait(timeout=5) == 0
            return
        os.write(master, b"y")
        wait_for(master, b"Matched 2 of 2 recent rows.")
        os.write(master, b"b")
        initial = wait_for(master, b"Bandwidth totals | 2 eligible of 2 kept headers",
                           b"Top conversations by bytes", b"1. 140 B | 1 packet | 198.51.100.12",
                           b"2. 28 B | 1 packet | UDP")
        assert b"IP addresses only" in initial and b"SYNTHETIC-DO-NOT-SHOW" not in initial
        os.write(master, b"s")
        updated = wait_for(master, b"Bandwidth totals | 3 eligible of 3 kept headers",
                           b"Top remote hosts by packets", b"1. 56 B | 2 packets | 198.51.100.11",
                           b"1. 56 B | 2 packets | UDP")
        assert b"SYNTHETIC-DO-NOT-SHOW" not in updated
        os.write(master, b"\x1b")
        wait_for(master, b"Filter: (none)", b"Matched 3 of 3 recent rows.")
        os.write(master, b"q")
        wait_for(master, b"\x1b[?1049l")
        assert process.wait(timeout=5) == 0
    finally:
        if process is not None and process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        os.close(slave)
        os.close(master)


if __name__ == "__main__":
    exercise(sys.argv[1], False)
    exercise(sys.argv[1], True)
