"""Exercise the real saved-packet detail CLI with synthetic fixtures only."""
import errno
import fcntl
import os
import pathlib
import pty
import re
import select
import struct
import subprocess
import sys
import tempfile
import termios
import time

from conversation_cli import pcap, tcp

WIRETAP = sys.argv[1]
ENTER_SCREEN = b"\x1b[?1049h"
EXIT_SCREEN = b"\x1b[?1049l"
FRAME = b"\x1b[H\x1b[2J"
PACKET_ONE = b"Packet detail view | packet 1 of 2"
PACKET_TWO = b"Packet detail view | packet 2 of 2"
COMPACT_BAR = b"n/p  ? Help  Q Quit"


class DetailTerminal:
    def __init__(self, path, *flags, cols=80):
        self.input_master, self.input_slave = pty.openpty()
        self.output_master, output_slave = pty.openpty()
        fcntl.ioctl(output_slave, termios.TIOCSWINSZ,
                    struct.pack("HHHH", 80, cols, 0, 0))
        self.input_mode = termios.tcgetattr(self.input_slave)
        self.buffer = bytearray()
        try:
            # Output stays readable independently of the input terminal.
            self.process = subprocess.Popen(
                [WIRETAP, "--detail-view", *flags, str(path)],
                stdin=self.input_slave, stdout=output_slave, stderr=output_slave,
                env={**os.environ, "TERM": "xterm"}, start_new_session=True)
        finally:
            os.close(output_slave)

    def __enter__(self):
        self.wait_for(ENTER_SCREEN)
        return self

    def __exit__(self, *_):
        try:
            if self.process.poll() is None:
                self.process.kill()
            self.process.wait(timeout=5)
        finally:
            if self.input_master is not None:
                os.close(self.input_master)
            os.close(self.input_slave)
            os.close(self.output_master)

    def wait_for(self, token, after=0):
        deadline = time.monotonic() + 5
        while (at := self.buffer.find(token, after)) < 0:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([self.output_master], [], [], remaining)[0]:
                raise AssertionError((token, bytes(self.buffer[after:])[-1000:]))
            try:
                part = os.read(self.output_master, 65536)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                part = b""
            if not part:
                raise AssertionError(("terminal closed before", token, bytes(self.buffer)[-1000:]))
            self.buffer.extend(part)
        return at

    def frame_containing(self, token, after=0):
        at = self.wait_for(token, after)
        start = self.buffer.rfind(FRAME, 0, at)
        assert start >= 0, "expected an alternate-screen frame"
        end = self.wait_for(FRAME, at)
        return bytes(self.buffer[start + len(FRAME):end])

    def send(self, data):
        os.write(self.input_master, data)

    def next_packet(self, key):
        after = len(self.buffer)
        self.send(key)
        return self.wait_for(PACKET_TWO, after)

    def open_help_and_press_next(self, at, key):
        self.send(b"?")
        help_at = self.wait_for(b"Wiretap help", at)
        self.send(key)
        frame_at = self.wait_for(FRAME, help_at)
        self.wait_for(b"Wiretap help", frame_at)
        return frame_at

    def resize(self, columns):
        fcntl.ioctl(self.output_master, termios.TIOCSWINSZ,
                    struct.pack("HHHH", 80, columns, 0, 0))

    def disconnect_input(self):
        os.close(self.input_master)
        self.input_master = None

    def clean_exit(self, after):
        self.wait_for(EXIT_SCREEN, after)
        assert self.process.wait(timeout=5) == 0
        if self.input_master is not None:
            assert termios.tcgetattr(self.input_slave) == self.input_mode, "input mode not restored"


def test_ctrl_c_after_next(path):
    with DetailTerminal(path) as terminal:
        at = terminal.next_packet(b"n")
        terminal.send(b"\x03")
        terminal.clean_exit(at)


def test_ctrl_d_after_uppercase_next(path):
    with DetailTerminal(path) as terminal:
        at = terminal.next_packet(b"N")
        terminal.send(b"\x04")
        terminal.clean_exit(at)


def test_ctrl_quit_while_help_is_modal(path):
    for next_key, quit_key in ((b"n", b"\x03"), (b"N", b"\x04")):
        with DetailTerminal(path) as terminal:
            packet_at = terminal.next_packet(next_key)
            at = terminal.open_help_and_press_next(packet_at, next_key)
            terminal.send(quit_key)
            terminal.clean_exit(at)
            assert b"Raw bytes" not in terminal.buffer[at:], "help exposed packet detail"


def test_hangup_leaves_output_open(path):
    for modal in (False, True):
        with DetailTerminal(path) as terminal:
            at = terminal.next_packet(b"N")
            if modal:
                at = terminal.open_help_and_press_next(at, b"n")
            terminal.disconnect_input()
            # Separate output proves termination came from input loss, not
            # an output descriptor that failed on the next redraw.
            terminal.clean_exit(at)


def test_modal_next_does_not_advance_packet(path):
    with DetailTerminal(path) as terminal:
        packet_at = terminal.wait_for(PACKET_ONE)
        at = terminal.open_help_and_press_next(packet_at, b"N")
        terminal.send(b"?")
        detail_at = terminal.wait_for(b"Raw bytes", at)
        visible = terminal.buffer[terminal.buffer.rfind(FRAME, at, detail_at):detail_at]
        assert PACKET_ONE in visible and PACKET_TWO not in visible, bytes(visible)
        quit_at = len(terminal.buffer)
        terminal.send(b"q")
        terminal.clean_exit(quit_at)


def assert_visible_width(frame, columns):
    plain = re.sub(rb"\x1b\[[0-9;]*m", b"", frame)
    assert b"\x1b" not in plain, plain
    for line in plain.splitlines():
        assert len(line) <= columns, (columns, line)


def test_detail_and_help_fit_each_narrow_width(path):
    for cols in range(20, 26):
        with DetailTerminal(path, "--field", "1", cols=cols) as terminal:
            detail = terminal.frame_containing(b"\x1b[7m")
            assert b"Raw bytes" in detail
            assert detail.splitlines()[-1] == COMPACT_BAR
            assert_visible_width(detail, cols)
            after = len(terminal.buffer)
            terminal.send(b"?")
            help_frame = terminal.frame_containing(b"Wiretap help", after)
            assert b"Raw bytes" not in help_frame
            assert help_frame.splitlines()[-1] == COMPACT_BAR
            assert_visible_width(help_frame, cols)
            quit_at = len(terminal.buffer)
            terminal.send(b"q")
            terminal.clean_exit(quit_at)


def test_live_resize_keeps_selection_and_width(path):
    with DetailTerminal(path, "--field", "1") as terminal:
        wide = terminal.frame_containing(PACKET_ONE)
        assert b"next/previous packet" in wide
        assert b"\x1b[7m" in wide
        at = len(terminal.buffer)
        terminal.resize(20)
        narrow = terminal.frame_containing(COMPACT_BAR, at)
        assert b"\x1b[7m" in narrow
        assert_visible_width(narrow, 20)
        at = len(terminal.buffer)
        terminal.resize(80)
        wide_again = terminal.frame_containing(b"next/previous packet", at)
        assert PACKET_ONE in wide_again
        assert wide_again == wide, "resize changed packet or field state"
        at = len(terminal.buffer)
        terminal.send(b"q")
        terminal.clean_exit(at)


def test_empty_and_limited_capture_in_a_narrow_terminal(directory):
    empty_path = directory / "empty.pcap"
    empty_path.write_bytes(pcap([]))
    limited_path = directory / "limited.pcap"
    sample_packet = tcp(1, 2, 31000, 80, 0x18, b"synthetic")
    limited_path.write_bytes(pcap([(i, 0, sample_packet) for i in range(4097)]))
    for fixture, notice in ((empty_path, b"This capture"),
                            (limited_path, b"Note: only the")):
        with DetailTerminal(fixture, cols=20) as terminal:
            frame = terminal.frame_containing(notice)
            assert_visible_width(frame, 20)
            assert frame.splitlines()[-1] == COMPACT_BAR
            at = len(terminal.buffer)
            terminal.send(b"q")
            terminal.clean_exit(at)


def main():
    with tempfile.TemporaryDirectory() as directory:
        path = pathlib.Path(directory) / "detail.pcap"
        path.write_bytes(pcap([
            (1, 0, tcp(1, 2, 31000, 80, 0x18, b"synthetic first")),
            (2, 0, tcp(2, 1, 80, 31000, 0x18, b"synthetic second")),
        ]))
        test_ctrl_c_after_next(path)
        test_ctrl_d_after_uppercase_next(path)
        test_ctrl_quit_while_help_is_modal(path)
        test_hangup_leaves_output_open(path)
        test_modal_next_does_not_advance_packet(path)
        test_detail_and_help_fit_each_narrow_width(path)
        test_live_resize_keeps_selection_and_width(path)
        test_empty_and_limited_capture_in_a_narrow_terminal(path.parent)
    print("saved detail synthetic-terminal checks passed")


if __name__ == "__main__":
    main()
