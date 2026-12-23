"""Save and reopen only generated offline PCAP fixtures via the real executable."""
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from check import EXE, ethernet, header, ipv4, ipv6, record, run, tcp, udp


class PcapCli(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="wiretap offline ")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.source = self.root / "source capture.pcap"
        self.dest = self.root / "new capture.pcap"

    def save(self, *args):
        return run("save", "--authorized", self.source, self.dest, *args)

    def assert_no_stage(self):
        self.assertEqual(list(self.root.glob(".wiretap-*")), [])

    def test_requires_consent_and_explicit_paths(self):
        for args in ((), (self.source, self.dest), ("--authorized", self.source),
                     ("--authorized", "-", self.dest), ("--authorized", self.source, "-"),
                     ("--authorized", "--interface", self.dest)):
            with self.subTest(args=args):
                result = run("save", *args)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertFalse(self.dest.exists())
                self.assert_no_stage()

    def test_big_endian_nanoseconds_export_with_exact_packet_bytes(self):
        link = 0x24000001
        body = ethernet(ipv4(udp(b"opaque fixture body"))) + b"\x00\x00\xc0\x0a"
        # Legacy global fields are ignored on input and normalized to zero.
        before = struct.pack(">IHHIIII", 0xA1B23C4D, 2, 4, 17, 42, 4096, link)
        before += record(body, order=">", seconds=12345, fraction=987654321, original=len(body) + 4)
        self.source.write_bytes(before)
        result = self.save()
        self.assertEqual(result.returncode, 0, result.stderr)
        after = self.dest.read_bytes()
        self.assertEqual(struct.unpack_from("<IHHIIII", after),
                         (0xA1B23C4D, 2, 4, 0, 0, 4096, link))
        self.assertEqual(struct.unpack_from("<IIII", after, 24),
                         (12345, 987654321, len(body), len(body) + 4))
        self.assertEqual(after[40:], body)
        self.assertIn("Saved 1 records", result.stdout)
        self.assertNotIn("opaque", result.stdout + result.stderr)
        self.assertEqual(self.source.read_bytes(), before)
        self.assert_no_stage()

    def test_open_roundtrip_keeps_order_timestamps_and_metadata(self):
        packets = (ethernet(ipv4(udp(b"first synthetic packet", destination=4444))),
                   ethernet(ipv4(udp(b"second synthetic packet", destination=5555))))
        self.source.write_bytes(header() + b"".join(
            record(packet, seconds=8 - i, fraction=900000 + i)
            for i, packet in enumerate(packets)
        ))
        saved = self.save()
        self.assertEqual(saved.returncode, 0, saved.stderr)
        first = run("open", self.source)
        second = run("open", self.dest)
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(first.stdout, second.stdout)
        self.assertEqual(self.source.read_bytes(), self.dest.read_bytes())
        self.assertIn("1 | 8.900000 s", second.stdout)
        self.assertIn("2 | 7.900001 s", second.stdout)
        self.assertIn("UDP 41000 -> 4444", second.stdout)
        self.assertNotIn("synthetic packet", second.stdout + second.stderr)

    def test_open_uses_the_existing_header_filter_for_rows_and_totals(self):
        packets = (ethernet(ipv4(udp(destination=443))),
                   ethernet(ipv4(tcp(destination=80), protocol=6)),
                   ethernet(ipv4(tcp(destination=443), protocol=6)),
                   ethernet(ipv4(tcp(destination=443), protocol=6)))
        self.source.write_bytes(header() + b"".join(map(record, packets)))
        result = run("open", "--filter", "tcp 192.0.2.1 port 443", "--limit", "1", self.source)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("3 | 1.000000 s", result.stdout)
        self.assertNotIn("\n4 | ", result.stdout)
        self.assertNotIn("UDP 41000", result.stdout)
        self.assertIn("Packets read: 4", result.stdout)
        self.assertIn("Packets matching filter: 2", result.stdout)
        self.assertIn("Showing first 1 of 2 matching packets", result.stdout)
        summary = run("open", self.source, "--summary", "--filter", "udp port 443")
        self.assertEqual(summary.returncode, 0, summary.stderr)
        self.assertIn("UDP: 1 packet", summary.stdout)
        self.assertNotIn("192.0.2.1", summary.stdout)
        rejected = run("open", "--filter", "invalid private token", self.source)
        self.assertEqual(rejected.returncode, 2, rejected.stderr)
        self.assertEqual(rejected.stdout, "")
        self.assertNotIn("private token", rejected.stderr)

    def test_selected_recorded_view_reuses_only_redacted_sentences(self):
        body = b"GET /fixture-only-target HTTP/1.1\r\nX-Fixture: not-displayed\r\n\r\nfixture body"
        http = ethernet(ipv4(tcp(payload=body, destination=80), protocol=6))
        self.source.write_bytes(header() + record(ethernet(ipv4(udp()))) + record(http))
        saved = self.save()
        self.assertEqual(saved.returncode, 0, saved.stderr)
        default = run("open", self.dest)
        self.assertEqual(default.returncode, 0, default.stderr)
        self.assertNotIn("HTTP", default.stdout)
        result = run("open", "--view-recorded", "--filter", "tcp port 80", self.dest)
        self.assertEqual(result.returncode, 0, result.stderr)
        legacy = run("--view-recorded", self.source)
        self.assertEqual(legacy.returncode, 0, legacy.stderr)
        http_row = next(line for line in legacy.stdout.splitlines() if "HTTP GET request" in line)
        self.assertIn(http_row, result.stdout)
        self.assertNotIn("UDP", result.stdout)
        for text in ("fixture-only-target", "not-displayed", "fixture body"):
            self.assertNotIn(text, result.stdout + result.stderr)

    def test_rejects_analyzer_incompatible_sizes_without_leaving_a_copy(self):
        for fixture, diagnostic in (
                (header(snaplen=256 * 1024 + 1), "snapshot above 256 KiB"),
                (header() + record(b"a", original=128 * 1024 * 1024 + 1), "128 MiB"),
                (header(linktype=147), "link type"),
                (header(linktype=0x08000001), "header flags")):
            with self.subTest(diagnostic=diagnostic):
                self.source.write_bytes(fixture)
                result = self.save()
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(diagnostic, result.stderr)
                self.assertFalse(self.dest.exists())
                self.assert_no_stage()

    def test_corruption_after_a_valid_packet_does_not_publish_a_partial_file(self):
        complete = header() + record(ethernet(ipv4(udp())))
        defects = (
            (b"partial header", "Incomplete packet header"),
            (record(b"synthetic")[0:-1], "Incomplete packet bytes"),
            (record(b"fixture", fraction=1000000), "Invalid fractional packet timestamp"),
            (record(b"fixture", original=1), "Invalid packet lengths"),
        )
        for defect, diagnostic in defects:
            with self.subTest(diagnostic=diagnostic):
                self.source.write_bytes(complete + defect)
                saved = self.save()
                reopened = run("open", "--limit", "1", self.source)
                for result in (saved, reopened):
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn(f"Packet 2: {diagnostic}", result.stderr)
                self.assertIn("1 | 1.000000 s", reopened.stdout)
                self.assertFalse(self.dest.exists())
                self.assert_no_stage()

    def test_rejects_partial_global_headers_or_pcapng_without_accessing_a_destination(self):
        for fixture, diagnostic in ((header()[:23], "Incomplete PCAP file header"),
                                    (bytes.fromhex("0a0d0d0a") + bytes(20), "PCAPNG is not supported")):
            with self.subTest(diagnostic=diagnostic):
                self.source.write_bytes(fixture)
                for result in (run("open", self.source), self.save()):
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn(diagnostic, result.stderr)
                    self.assertEqual(result.stdout, "")
                self.assertFalse(self.dest.exists())
                self.assert_no_stage()

    def test_record_cap_allows_exact_eof_but_not_a_partial_export(self):
        # Zero-byte packet records still consume a record slot and a 16-byte header.
        exact = header() + record(b"", original=0) * 4096
        self.source.write_bytes(exact)
        saved = self.save()
        self.assertEqual(saved.returncode, 0, saved.stderr)
        self.assertEqual(self.dest.read_bytes(), exact)
        result = run("open", "--summary", self.dest)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Packets read: 4096", result.stdout)
        self.assertNotIn("limit reached", result.stdout)
        self.dest.unlink()
        self.source.write_bytes(exact + record(b"omitted")[:16])
        result = run("open", "--summary", self.source)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Packets read: 4096", result.stdout)
        self.assertIn("scan limit reached", result.stdout)
        saved = self.save()
        self.assertEqual(saved.returncode, 1, saved.stderr)
        self.assertIn("4,096 records", saved.stderr)
        self.assertFalse(self.dest.exists())
        self.assert_no_stage()

    def test_total_byte_cap_counts_headers_and_never_reads_the_next_body(self):
        total = 64 * 1024 * 1024
        packet_size = (total - 24 - 4 * 16) // 4
        with self.source.open("wb") as file:
            file.write(header(snaplen=16 * 1024 * 1024))
            for _ in range(4):
                file.write(struct.pack("<IIII", 1, 0, packet_size, packet_size))
                file.seek(packet_size - 1, 1)
                file.write(b"\0")
            self.assertEqual(file.tell(), total)
            file.write(record(b"x")[:16])
        result = run("open", "--summary", self.source)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("scan limit reached", result.stdout)
        self.assertIn("Packets read: 4", result.stdout)
        saved = self.save()
        self.assertEqual(saved.returncode, 1, saved.stderr)
        self.assertIn("64 MiB", saved.stderr)
        self.assertFalse(self.dest.exists())
        self.assert_no_stage()

    def test_refuses_source_and_destination_links_including_parent_directories(self):
        self.source.write_bytes(header())
        alias = self.root / "linked source.pcap"
        target = self.root / "untouched.pcap"
        real_dir = self.root / "real directory"
        real_dir.mkdir()
        (real_dir / "source.pcap").write_bytes(header())
        parent_link = self.root / "linked directory"
        try:
            alias.symlink_to(self.source)
            self.dest.symlink_to(target)
            parent_link.symlink_to(real_dir, target_is_directory=True)
        except (OSError, NotImplementedError) as error:
            self.skipTest(f"symlink creation unavailable in this job: {error}")
        cases = (("open", alias), ("open", parent_link / "source.pcap"),
                 ("save", "--authorized", alias, target),
                 ("save", "--authorized", self.source, self.dest),
                 ("save", "--authorized", self.source, parent_link / "new.pcap"))
        for command in cases:
            with self.subTest(command=command[0]):
                result = run(*command)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(result.stdout, "")
        self.assertTrue(self.dest.is_symlink())
        self.assertTrue(parent_link.is_symlink())
        self.assertFalse(target.exists())
        self.assertEqual(list(real_dir.iterdir()), [real_dir / "source.pcap"])
        self.assert_no_stage()

    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX-only special file fixture")
    def test_special_file_is_rejected_without_waiting_for_a_writer(self):
        os.mkfifo(self.source)
        for result in (run("open", self.source), self.save()):
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("regular", result.stderr)
        self.assertFalse(self.dest.exists())
        self.assert_no_stage()

    @unittest.skipUnless(os.name == "posix", "POSIX directory permission bits")
    def test_will_not_stage_packet_bytes_in_a_shared_writable_directory(self):
        self.source.write_bytes(header())
        shared = self.root / "shared"
        shared.mkdir()
        shared.chmod(0o777)
        result = run("save", "--authorized", self.source, shared / self.dest.name)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("other accounts cannot write", result.stderr)
        self.assertEqual(list(shared.iterdir()), [])

    def test_all_supported_link_types_reopen_in_both_precisions_and_byte_orders(self):
        v4 = ipv4(udp(b"synthetic fixture", destination=4321))
        v6 = ipv6(udp(b"synthetic fixture", destination=4321))
        for link, frame in ((1, ethernet(v4)), (101, v4), (101, v6), (228, v4), (229, v6)):
            for big_endian in (False, True):
                for nanos in (False, True):
                    with self.subTest(link=link, big_endian=big_endian, nanos=nanos):
                        order = ">" if big_endian else "<"
                        fraction = 987654321 if nanos else 987654
                        self.source.write_bytes(header(order=order, nano=nanos, linktype=link)
                                                + record(frame, order=order, seconds=2, fraction=fraction))
                        saved = self.save()
                        self.assertEqual(saved.returncode, 0, saved.stderr)
                        self.assertEqual(self.dest.read_bytes(),
                                         header(nano=nanos, linktype=link)
                                         + record(frame, seconds=2, fraction=fraction))
                        reopened = run("open", self.dest)
                        self.assertEqual(reopened.returncode, 0, reopened.stderr)
                        self.assertIn(f"2.{fraction} s", reopened.stdout)
                        self.assertIn("UDP 41000 -> 4321", reopened.stdout)
                        self.assertNotIn("synthetic fixture", reopened.stdout)
                        self.dest.unlink()

    def test_an_export_remains_usable_in_the_existing_follow_and_bandwidth_views(self):
        body = ethernet(ipv4(tcp(destination=443), protocol=6))
        self.source.write_bytes(header() + record(body))
        result = self.save()
        self.assertEqual(result.returncode, 0, result.stderr)
        for args in (("--follow-record", "1"), ("--bandwidth",)):
            with self.subTest(args=args):
                baseline = run(*args, self.source)
                reopened = run(*args, self.dest)
                self.assertEqual(baseline.returncode, 0, baseline.stderr)
                self.assertEqual(reopened.returncode, 0, reopened.stderr)
                self.assertEqual(baseline.stdout, reopened.stdout)
                self.assertIn("192.0.2.1", reopened.stdout)

    @unittest.skipUnless(os.name == "posix", "POSIX umask")
    def test_restrictive_umask_does_not_strand_staging_or_an_unreadable_export(self):
        self.source.write_bytes(header() + record(ethernet(ipv4(udp()))))
        result = subprocess.run(
            [EXE, "save", "--authorized", str(self.source), str(self.dest)],
            capture_output=True, text=True, check=False, timeout=5, umask=0o777,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.dest.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.dest.read_bytes(), self.source.read_bytes())
        self.assert_no_stage()

    def test_will_not_replace_a_file_or_the_input(self):
        self.source.write_bytes(header())
        self.dest.write_bytes(b"existing fixture")
        for destination, before in ((self.dest, b"existing fixture"), (self.source, header())):
            result = run("save", "--authorized", self.source, destination)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("already exists", result.stderr)
            self.assertEqual(destination.read_bytes(), before)
        self.assert_no_stage()


if __name__ == "__main__":
    unittest.main()
