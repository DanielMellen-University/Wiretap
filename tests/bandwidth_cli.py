"""Exercise the actual saved-bandwidth CLI with synthetic documentation addresses."""
import ipaddress
import pathlib
import struct
import subprocess
import sys
import tempfile

from conversation_cli import ip4, pcap, tcp


def run(binary, *args):
    return subprocess.run([binary, "--bandwidth", *map(str, args)],
                          capture_output=True, text=True, timeout=8)


def dns_name(name):
    return b"".join(bytes((len(label),)) + label for label in name.split(b".")) + b"\x00"


def dns_answer(name, address, owner=None, flags=0x8180, tail=b""):
    value = ipaddress.ip_address(address)
    record_type = 1 if value.version == 4 else 28
    return (struct.pack(">HHHHHH", 7, flags, 1, 1, 0, 0) + dns_name(name) +
            struct.pack(">HH", record_type, 1) + (b"\xc0\x0c" if owner is None else dns_name(owner)) +
            struct.pack(">HHIH", record_type, 1, 60, len(value.packed)) + value.packed + tail)


def dns_udp(data, source=7, destination=1):
    return ip4(source, destination, 17, struct.pack(">HHHH", 53, 45320, 8 + len(data), 0) + data)


def tcp6(source, destination):
    return (struct.pack(">IHBB16s16s", 0x60000000, 20, 6, 64,
                        ipaddress.IPv6Address(source).packed, ipaddress.IPv6Address(destination).packed) +
            struct.pack(">HHIIBBHHH", 31000, 443, 0, 0, 0x50, 0x02, 0, 0, 0))


def test_dns(binary, path):
    named = dns_answer(b"Cache.Example.test", "192.0.2.2")
    named6 = dns_answer(b"v6.Example.test", "2001:db8::2")
    unscoped = dns_answer(b"out-of-scope.example.test", "192.0.2.3")
    wrong_owner = dns_answer(b"example.test", "192.0.2.3", owner=b"unexpected.example.test")
    malformed = dns_answer(b"broken.example.test", "192.0.2.3", tail=b"extra")
    truncated = dns_answer(b"partial.example.test", "192.0.2.3", flags=0x8380)
    invalid = dns_answer(b"bad\x1b-label.example.test", "192.0.2.3")
    caps = [
        (1, 0, tcp(1, 2, 31000, 80, 0x18, b"a" * 180)),
        (2, 0, tcp(1, 3, 31001, 80, 0x18, b"b" * 100)),
        (3, 0, tcp6("2001:db8::1", "2001:db8::2")),
        (4, 0, dns_udp(named)),
        (5, 0, tcp(8, 1, 53, 45670, 0x18, struct.pack(">H", len(named6)) + named6)),
        (6, 0, dns_udp(unscoped, 9, 10)),
        (7, 0, dns_udp(wrong_owner)),
        (8, 0, dns_udp(malformed)),
        (9, 0, dns_udp(truncated)),
        (10, 0, dns_udp(invalid)),
    ]
    path.write_bytes(pcap(caps))
    answer = run(binary, "--local", "192.0.2.1", "--local", "2001:db8::1", path)
    assert answer.returncode == 0, answer.stderr
    assert "192.0.2.2 | observed DNS: cache.example.test" in answer.stdout, answer.stdout
    assert "2001:db8::2 | observed DNS: v6.example.test" in answer.stdout
    assert "192.0.2.3 | observed DNS" not in answer.stdout
    assert all(value not in answer.stdout for value in
               ("out-of-scope", "unexpected", "broken", "partial", "\x1b"))


def test_dns_conflicts(binary, path):
    baseline = [
        (1, 0, tcp(1, 2, 31000, 80, 0x18, b"a" * 400)),
        (2, 0, dns_udp(dns_answer(b"Cache.Example.test", "192.0.2.2"))),
        (3, 0, dns_udp(dns_answer(b"cache.example.test", "192.0.2.2"))),
    ]
    path.write_bytes(pcap(baseline))
    verified = run(binary, "--local", "192.0.2.1", path)
    assert verified.returncode == 0 and "192.0.2.2 | observed DNS: cache.example.test" in verified.stdout
    path.write_bytes(pcap(baseline + [
        (4, 0, dns_udp(dns_answer(b"conflict.example.test", "192.0.2.2"))),
        (5, 0, dns_udp(dns_answer(b"Cache.Example.test", "192.0.2.2"))),
    ]))
    ambiguous = run(binary, "--local", "192.0.2.1", path)
    assert ambiguous.returncode == 0 and "192.0.2.2 | observed DNS:" not in ambiguous.stdout
    assert "cache.example" not in ambiguous.stdout and "conflict.example" not in ambiguous.stdout


def test_capture_budget(binary, path):
    data = tcp(1, 2, 31000, 80, 0x02)
    path.write_bytes(pcap([(1, 0, data)] * 4097))
    capped = run(binary, "--local", "192.0.2.1", path)
    assert capped.returncode == 0, capped.stderr
    assert "4096 eligible of 4096 records (scan limit)" in capped.stdout
    assert "163840 B | 4096 packets | 192.0.2.2" in capped.stdout
    maximum = 16 * 1024 * 1024
    length = maximum - 1
    with path.open("wb") as file:
        file.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, maximum, 101))
        for sec in range(4):
            file.write(struct.pack("<IIII", sec, 0, length, length))
            file.write(data)
            file.seek(length - len(data), 1)
        file.write(struct.pack("<IIII", 5, 0, maximum, maximum))
    bounded = run(binary, "--local", "192.0.2.1", path)
    assert bounded.returncode == 0, bounded.stderr
    assert "4 eligible of 4 records (scan limit)" in bounded.stdout
    assert "67108860 B | 4 packets" in bounded.stdout
    path.write_bytes(pcap([(1, 0, data)]) + b"short header")
    corrupt = run(binary, path)
    assert corrupt.returncode == 1 and "Packet 2: Incomplete packet header" in corrupt.stderr
    assert not corrupt.stdout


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
        test_dns(binary, path)
        test_dns_conflicts(binary, path)
        test_capture_budget(binary, path)


if __name__ == "__main__":
    main(sys.argv[1])
