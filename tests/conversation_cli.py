"""Drive the actual offline CLI with synthetic frames, without sockets."""
import os
import pathlib
import struct
import subprocess
import sys
import tempfile


def ip4(src, dst, protocol, data, flags=0):
    return struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(data), 0, flags,
                       64, protocol, 0, bytes((192, 0, 2, src)),
                       bytes((192, 0, 2, dst))) + data


def tcp(src, dst, source_port, destination_port, flags, data=b""):
    segment = struct.pack(">HHIIBBHHH", source_port, destination_port, 0, 0,
                          0x50, flags, 0, 0, 0) + data
    return ip4(src, dst, 6, segment)


def pcap(packets, nanoseconds=True):
    magic = 0xA1B23C4D if nanoseconds else 0xA1B2C3D4
    header = struct.pack("<IHHIIII", magic, 2, 4, 0, 0, 65535, 101)
    return header + b"".join(struct.pack("<IIII", sec, frac, len(frame), len(frame)) + frame
                             for sec, frac, frame in packets)


def follow(binary, ordinal, path):
    return subprocess.run([binary, "--follow-record", str(ordinal), str(path)],
                          capture_output=True, text=True, timeout=8)


def main(binary, buffer_test):
    with tempfile.TemporaryDirectory() as directory:
        path = pathlib.Path(directory) / "conversation.pcap"
        path.write_bytes(pcap([
            (22, 123, tcp(2, 1, 80, 31000, 0x12)),
            (21, 999999955, tcp(1, 2, 31000, 80, 0x02)),
            (22, 122, tcp(2, 1, 80, 32000, 0x02)),
            (22, 123, tcp(1, 2, 31000, 80, 0x18, b"private-sentinel")),
            (22, 122, tcp(1, 2, 31000, 80, 0x10)),
        ]))
        retained = subprocess.run([buffer_test, str(path)], capture_output=True, text=True, timeout=8)
        assert retained.returncode == 0, retained.stderr
        result = follow(binary, 1, path)
        assert result.returncode == 0, result.stderr
        assert "TCP | A: 192.0.2.1:31000 | B: 192.0.2.2:80" in result.stdout
        rows = [line for line in result.stdout.splitlines() if line.startswith("#")]
        assert [row.split()[0] for row in rows] == ["#2", "#5", "#1", "#4"], rows
        assert "21.999999955 s | A -> B" in rows[0]
        assert "22.000000123 s | B -> A" in rows[2]
        assert "private-sentinel" not in result.stdout
        assert follow(binary, 6, path).returncode == 1
        for bad in ("0", "-1", "1x", "4294967296"):
            invalid = follow(binary, bad, path)
            assert invalid.returncode == 2 and "positive packet number" in invalid.stderr
        nonfile = follow(binary, 1, directory)
        assert nonfile.returncode == 1 and "regular saved PCAP" in nonfile.stderr
        if hasattr(os, "mkfifo"):
            fifo = pathlib.Path(directory) / "not-a-capture"
            os.mkfifo(fifo)
            nonfile = follow(binary, 1, fifo)
            assert nonfile.returncode == 1 and "regular saved PCAP" in nonfile.stderr
        path.write_bytes(pcap([(1, 0, b"")]))
        invalid = follow(binary, 1, path)
        assert invalid.returncode == 1 and "no supported conversation" in invalid.stderr
        path.write_bytes(pcap([(1, 0, tcp(1, 2, 31000, 80, 0x02))]) + b"bad")
        invalid = follow(binary, 1, path)
        assert invalid.returncode == 1 and "Incomplete packet header" in invalid.stderr
        assert not invalid.stdout
        no_terminal = subprocess.run([binary, "--follow", str(path)], capture_output=True,
                                     text=True, timeout=8)
        assert no_terminal.returncode == 2 and "needs a terminal" in no_terminal.stderr
        first = tcp(1, 2, 31000, 80, 0x02)
        other = tcp(1, 2, 32000, 80, 0x02)
        path.write_bytes(pcap([(1, 123, first)] + [(2, 444, other)] * 4095 + [(3, 555, first)],
                              nanoseconds=False))
        capped = follow(binary, 1, path)
        assert capped.returncode == 0, capped.stderr
        assert "1 matching packet from 4096 scanned records (scan limit)" in capped.stdout
        assert "#1 | 1.000123 s" in capped.stdout
        assert "#4097" not in capped.stdout
        beyond = follow(binary, 4097, path)
        assert beyond.returncode == 1 and "scan limit" in beyond.stderr
        # The next validated record header can put its body beyond the budget.
        # The intentionally absent body must not invalidate the retained prefix.
        maximum = 16 * 1024 * 1024
        for packet_size in (maximum, maximum - 1):
            with path.open("wb") as file:
                file.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, maximum, 101))
                for seconds in range(1, 5):
                    file.write(struct.pack("<IIII", seconds, 0, packet_size, packet_size))
                    file.write(first)
                    file.seek(packet_size - len(first), 1)
                file.write(struct.pack("<IIII", 5, 0, maximum, maximum))
            bounded = follow(binary, 1, path)
            assert bounded.returncode == 0, bounded.stderr
            assert "4 matching packets from 4 scanned records (scan limit)" in bounded.stdout
            assert "#5" not in bounded.stdout


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
