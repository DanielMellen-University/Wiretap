"""Create a tiny synthetic Wiretap demo. No interfaces are opened."""
import argparse
from pathlib import Path
from struct import pack


def ethernet_ip(protocol, layer4):
    # Locally administered MACs and documentation-only IP addresses.
    macs = bytes.fromhex("0200000000020200000000010800")
    ip = pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(layer4), 0, 0, 64, protocol,
              0, bytes((192, 0, 2, 1)), bytes((198, 51, 100, 2)))
    # Synthetic packets intentionally leave checksums unset; Wiretap reads metadata.
    return macs + ip + layer4


def summary_packets():
    question = b"\x07example\x03com\0" + pack("!HH", 1, 1)
    dns = pack("!6H", 1, 0x0100, 1, 0, 0, 0) + question
    http = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    site = b"example.com"
    entry = b"\0" + pack("!H", len(site)) + site
    server_names = pack("!H", len(entry)) + entry
    extension = pack("!HH", 0, len(server_names)) + server_names
    hello = (b"\x03\x03" + bytes(32) + b"\0\0\x02\x13\x01\x01\0"
             + pack("!H", len(extension)) + extension)
    handshake = b"\x01" + len(hello).to_bytes(3, "big") + hello
    tls = b"\x16\x03\x01" + pack("!H", len(handshake)) + handshake
    return (
        ethernet_ip(17, pack("!4H", 41000, 53, 8 + len(dns), 0) + dns),
        ethernet_ip(6, pack("!HHIIBBHHH", 41000, 80, 0, 0, 0x50, 0x18, 4096, 0, 0) + http),
        ethernet_ip(6, pack("!HHIIBBHHH", 41000, 443, 0, 0, 0x50, 0x18, 4096, 0, 0) + tls),
    )


def demo_bytes(include_summaries=False):
    header = pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    udp = ethernet_ip(17, pack("!HHHH", 41000, 4321, 8, 0))
    tcp = ethernet_ip(6, pack("!HHIIBBHHH", 41000, 443, 0, 0, 0x50, 2, 4096, 0, 0))
    ping = ethernet_ip(1, bytes((8, 0)) + bytes(6))
    packets = (udp, tcp, ping)
    if include_summaries:
        packets += summary_packets()
    return header + b"".join(
        pack("<IIII", 1, index * 1000, len(packet), len(packet)) + packet
        for index, packet in enumerate(packets)
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--protocol-summaries", action="store_true",
                        help="include synthetic DNS, HTTP and TLS metadata examples")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        with args.output.open("xb") as file:
            file.write(demo_bytes(args.protocol_summaries))
    except FileExistsError:
        parser.exit(1, f"Not overwriting an existing file: {args.output}\n")


if __name__ == "__main__":
    main()
