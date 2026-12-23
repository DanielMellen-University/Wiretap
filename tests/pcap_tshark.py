"""Optional independent format check on a newly generated, offline fixture."""
from decimal import Decimal
import os
from pathlib import Path
import subprocess
import sys
import tempfile

TSHARK = sys.argv.pop(2)
from check import ethernet, header, ipv4, record, run, udp


def main():
    with tempfile.TemporaryDirectory(prefix="wiretap tshark ") as folder:
        directory = Path(folder)
        source = directory / "input.pcap"
        saved = directory / "saved.pcap"
        # Include Ethernet padding; these documentation addresses are never sent.
        body = ethernet(ipv4(udp(b"fixture"))).ljust(60, b"\0")
        source.write_bytes(header(order=">", nano=True) + record(
            body, order=">", seconds=42, fraction=123456789))
        result = run("save", "--authorized", source, saved)
        if result.returncode != 0:
            raise RuntimeError(result.stderr)

        result = subprocess.run(
            [TSHARK, "-n", "-r", str(saved), "-T", "fields",
             "-e", "frame.number", "-e", "frame.time_epoch", "-e", "frame.cap_len", "-e", "frame.len"],
            check=False, capture_output=True, text=True, timeout=15,
            env={**os.environ, "LC_ALL": "C", "WIRESHARK_CONFIG_DIR": folder},
        )
        # This TShark startup notice is unrelated to file parsing.
        warnings = [line for line in result.stderr.splitlines() if line and not (
            line.startswith("Running as user ") and "This could be dangerous." in line)]
        if result.returncode != 0 or warnings:
            raise RuntimeError(result.stderr or "TShark could not read the exported fixture")
        index, time, captured, original = result.stdout.strip().split("\t")
        if (int(index), Decimal(time), int(captured), int(original)) != (1, Decimal("42.123456789"), 60, 60):
            raise RuntimeError("TShark decoded an unexpected record or timestamp")


if __name__ == "__main__":
    main()
