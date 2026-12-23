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


def demo_bytes():
    header = pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    udp = ethernet_ip(17, pack("!HHHH", 41000, 4321, 8, 0))
    tcp = ethernet_ip(6, pack("!HHIIBBHHH", 41000, 443, 0, 0, 0x50, 2, 4096, 0, 0))
    ping = ethernet_ip(1, bytes((8, 0)) + bytes(6))
    return header + b"".join(
        pack("<IIII", 1, index * 1000, len(packet), len(packet)) + packet
        for index, packet in enumerate((udp, tcp, ping))
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        with args.output.open("xb") as file:
            file.write(demo_bytes())
    except FileExistsError:
        parser.exit(1, f"Not overwriting an existing file: {args.output}\n")


if __name__ == "__main__":
    main()
