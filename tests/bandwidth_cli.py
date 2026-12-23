"""Exercise the actual saved-bandwidth CLI with synthetic documentation addresses."""
import pathlib
import subprocess
import sys
import tempfile

from conversation_cli import pcap, tcp


def run(binary, *args):
    return subprocess.run([binary, "--bandwidth", *map(str, args)],
                          capture_output=True, text=True, timeout=8)


def main(binary):
    with tempfile.TemporaryDirectory() as directory:
        path = pathlib.Path(directory) / "bandwidth.pcap"
        # All addresses are 192.0.2.0/24 documentation addresses.  User endpoint is .1.
        path.write_bytes(pcap([
            (1, 1, tcp(1, 2, 31000, 80, 0x18, b"q" * 160)),
            (1, 2, tcp(2, 1, 80, 31000, 0x10)),
            (1, 3, tcp(1, 3, 31001, 443, 0x02)),
            (1, 4, tcp(3, 1, 443, 31001, 0x12)),
            (1, 5, tcp(1, 3, 31001, 443, 0x10)),
            (1, 6, tcp(4, 3, 31002, 443, 0x10, b"z" * 400)),
        ]))
        weighted = run(binary, "--local", "192.0.2.1", path)
        assert weighted.returncode == 0, weighted.stderr
        assert "5 eligible of 6 records" in weighted.stdout
        assert "Top remote hosts by bytes | 2 of 2" in weighted.stdout
        assert "1. 240 B | 2 packets | 192.0.2.2" in weighted.stdout
        assert "2. 120 B | 3 packets | 192.0.2.3" in weighted.stdout
        assert "192.0.2.4" not in weighted.stdout
        assert "Top conversations by bytes | 2 of 2" in weighted.stdout
        assert "240 B | 2 packets | TCP | A: 192.0.2.1:31000 | B: 192.0.2.2:80" in weighted.stdout
        many = run(binary, "--packets", "--local", "192.0.2.1", path)
        assert many.returncode == 0, many.stderr
        assert "1. 120 B | 3 packets | 192.0.2.3" in many.stdout
        assert "1. 120 B | 3 packets | TCP | A: 192.0.2.1:31001" in many.stdout
        all_hosts = run(binary, path)
        assert all_hosts.returncode == 0 and "Top observed hosts by bytes | 4 of 4" in all_hosts.stdout
        invalid = run(binary, "--local", "localhost", path)
        assert invalid.returncode == 2 and "numeric IPv4 or IPv6" in invalid.stderr


if __name__ == "__main__":
    main(sys.argv[1])
