"""Snapshot checks for the packet detail CLI and view on synthetic captures."""
import os
import struct
import subprocess
import sys
import tempfile

WIRETAP = sys.argv[1]
SNAPSHOTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "packet_detail_snapshots")
failures = 0


def pcap(path, linktype, packets):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)
    for data, original in packets:
        out += struct.pack("<IIII", 1, 0, len(data), original) + data
    with open(path, "wb") as handle:
        handle.write(out)


def ethernet(ethertype):
    return bytes.fromhex("001122334455667788" + "99aabb") + struct.pack(">H", ethertype)


def ipv4(protocol, payload_length):
    return (bytes([0x45, 0, 0, 0]) + struct.pack(">H", 0x1C46) + struct.pack(">H", 0x4000)
            + bytes([64, protocol, 0xB1, 0xE6]) + bytes([192, 168, 0, 1, 192, 168, 0, 2]))


def with_ipv4_length(frame):
    return frame[:16] + struct.pack(">H", len(frame) - 14) + frame[18:]


def fixtures(folder):
    tcp = struct.pack(">HHIIBBHHH", 12345, 80, 1, 0, 0x50, 0x02, 8192, 0, 0)
    frame = with_ipv4_length(ethernet(0x0800) + ipv4(6, 0) + tcp)
    pcap(os.path.join(folder, "tcp.pcap"), 1, [(frame, len(frame))])
    pcap(os.path.join(folder, "trunc.pcap"), 1, [(frame[:40], len(frame))])

    dns = (struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
           + b"\x07example\x03com\x00" + struct.pack(">HH", 1, 1))
    udp = struct.pack(">HHHH", 51000, 53, 8 + len(dns), 0) + dns
    frame = with_ipv4_length(ethernet(0x0800) + ipv4(17, 0) + udp)
    pcap(os.path.join(folder, "dns.pcap"), 1, [(frame, len(frame))])

    icmp = bytes([128, 0, 0, 0, 0x12, 0x34, 0, 1]) + b"abcdefgh"
    ip6 = (bytes([0x60, 0, 0, 0]) + struct.pack(">H", len(icmp)) + bytes([58, 64])
           + bytes.fromhex("20010db8000000000000000000000001")
           + bytes.fromhex("20010db8000000000000000000000002"))
    frame = ethernet(0x86DD) + ip6 + icmp
    pcap(os.path.join(folder, "icmp6.pcap"), 1, [(frame, len(frame))])

    arp = (struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1) + bytes.fromhex("66778899aabb")
           + bytes([192, 168, 0, 1]) + bytes(6) + bytes([192, 168, 0, 2]))
    frame = ethernet(0x0806) + arp
    pcap(os.path.join(folder, "arp.pcap"), 1, [(frame, len(frame))])


def run(*args):
    result = subprocess.run([WIRETAP, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return result.returncode, result.stdout.replace(b"\r\n", b"\n"), result.stderr.decode(errors="replace")


def check(name, condition, detail=""):
    global failures
    if condition:
        print("ok", name)
    else:
        failures += 1
        print("FAIL", name, detail)


def snapshot(name, *args):
    code, out, err = run(*args)
    with open(os.path.join(SNAPSHOTS, name + ".txt"), "rb") as handle:
        expected = handle.read().replace(b"\r\n", b"\n")
    if code != 0 or out != expected:
        import difflib
        diff = "".join(difflib.unified_diff(expected.decode().splitlines(True), out.decode().splitlines(True)))
        check(name, False, "exit %d %s\n%s" % (code, err, diff))
    else:
        check(name, True)


def main():
    with tempfile.TemporaryDirectory() as folder:
        fixtures(folder)
        path = lambda name: os.path.join(folder, name)
        snapshot("tcp", "--detail", "1", path("tcp.pcap"))
        snapshot("tcp_field16", "--detail", "1", "--field", "16", path("tcp.pcap"))
        snapshot("dns_field25", "--detail", "1", "--field", "25", path("dns.pcap"))
        snapshot("icmp6_field10", "--detail", "1", "--field", "10", path("icmp6.pcap"))
        snapshot("truncated", "--detail", "1", path("trunc.pcap"))
        snapshot("arp_field9", "--detail", "1", "--field", "9", path("arp.pcap"))
        snapshot("view_tcp_field2", "--detail-view", "--field", "2", path("tcp.pcap"))

        code, out, err = run("--detail", "2", path("tcp.pcap"))
        check("missing packet", code == 1 and "does not exist" in err)
        code, out, err = run("--detail", "1", "--field", "99", path("tcp.pcap"))
        check("missing field", code == 1 and "field 99 does not exist" in err)
        code, out, err = run("--detail", path("tcp.pcap"))
        check("bad packet number", code == 2)
        code, out, err = run("--detail", "1", "--field", "16", path("dns.pcap"))
        check("highlight differs by field", code == 0 and b"[00 35]" in out)
        code, out, err = run("--help")
        check("help lists detail", code == 0 and b"--detail <packet-number>" in out)
    if failures:
        print("%d packet detail CLI checks failed" % failures)
        return 1
    print("packet detail CLI snapshots passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
