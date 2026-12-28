"""Run the public Wiretap command against synthetic fixture data only."""
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

EXE = str(Path(sys.argv.pop(1)).resolve())
LIST_TEST = str(Path(sys.argv.pop(1)).resolve()) if len(sys.argv) > 1 else None


def run(*args):
    return subprocess.run(
        [EXE, *map(str, args)], capture_output=True, text=True, check=False,
        timeout=5,
    )


def header(order="<", nano=False, snaplen=65535, linktype=1, version=(2, 4)):
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    return struct.pack(order + "IHHIIII", magic, *version, 0, 0, snaplen, linktype)


def record(data, order="<", seconds=1, fraction=0, original=None):
    if original is None:
        original = len(data)
    return struct.pack(order + "IIII", seconds, fraction, len(data), original) + data



def ethernet(payload=b"", ethertype=0x0800):
    return bytes.fromhex("020000000002020000000001") + struct.pack("!H", ethertype) + payload


def ipv4(payload=b"", protocol=17, fragments=0, options=b"", total=None):
    if total is None:
        total = 20 + len(options) + len(payload)
    return struct.pack(
        "!BBHHHBBH4s4s", 0x45 + len(options) // 4, 0, total, 0, fragments,
        64, protocol, 0, bytes((192, 0, 2, 1)), bytes((198, 51, 100, 2)),
    ) + options + payload


def ipv6(payload=b"", protocol=17, length=None):
    if length is None:
        length = len(payload)
    return struct.pack(
        "!IHBB16s16s", 0x60000000, length, protocol, 64,
        bytes.fromhex("20010db8000000000000000000000001"),
        bytes.fromhex("20010db8000000000000000000000002"),
    ) + payload


def udp(payload=b"", length=None, source=41000, destination=4321):
    if length is None:
        length = 8 + len(payload)
    return struct.pack("!HHHH", source, destination, length, 0) + payload


def tcp(offset=5, flags=0x12, payload=b"", source=41000, destination=443):
    return (struct.pack("!HHIIBBHHH", source, destination, 0, 0, offset << 4, flags, 4096, 0, 0)
            + payload)


def dns_wire_name(*labels):
    return b"".join(bytes([len(label)]) + label for label in labels) + b"\0"


def dns_message(name=None, kind=1, flags=0x0100, answers=b"", answer_count=0,
                authority=b"", authority_count=0, extra=b"", extra_count=0):
    if name is None:
        name = dns_wire_name(b"example", b"com")
    return (struct.pack("!6H", 1, flags, 1, answer_count, authority_count, extra_count)
            + name + struct.pack("!HH", kind, 1) + answers + authority + extra)


def dns_resource(name, data, kind=1, record_class=1):
    return name + struct.pack("!HHIH", kind, record_class, 60, len(data)) + data


def tls_extension(kind, content):
    return struct.pack("!HH", kind, len(content)) + content


def tls_hello(extensions=None, session=b"", suites=b"\x13\x01", compression=b"\0"):
    body = (b"\x03\x03" + bytes(32) + bytes([len(session)]) + session
            + struct.pack("!H", len(suites)) + suites
            + bytes([len(compression)]) + compression)
    if extensions is not None:
        body += struct.pack("!H", len(extensions)) + extensions
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def tls_host_extension(host):
    item = b"\0" + struct.pack("!H", len(host)) + host
    return tls_extension(0, struct.pack("!H", len(item)) + item)


def inspect(data, *args):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "offline capture.pcap"
        path.write_bytes(data)
        return run(*args, path)


class CommandTests(unittest.TestCase):
    def test_help(self):
        result = run("--help")
        self.assertEqual(result.returncode, 0)
        self.assertIn("Usage: wiretap", result.stdout)
        self.assertEqual(result.stderr, "")

    def test_intro_is_ascii_offline_and_needs_no_file(self):
        result = run("--intro")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertTrue(result.stdout.isascii())
        self.assertIn("Welcome to Wiretap", result.stdout)
        self.assertIn("wiretap open sample.pcap", result.stdout)
        self.assertIn("No admin rights or live capture are needed", result.stdout)
        self.assertIn("does not start capture", result.stdout)
        self.assertNotIn("Local view:", result.stdout)
        self.assertEqual(run("--intro", "unexpected").returncode, 2)

    def test_version(self):
        self.assertEqual(run("--version").stdout.strip(), "Wiretap 0.1.0")

    def test_local_capture_requires_explicit_selection_and_consent(self):
        for args in (("--capture-summary",), ("--capture-summary", "example0"),
                     ("--capture-summary", "", "--authorized"),
                     ("--capture-summary", "--authorized", "--authorized"),
                     ("--capture-summary", "example0", "--yes")):
            result = run(*args)
            self.assertEqual(result.returncode, 2)
            self.assertIn("select one local interface and confirm authorization", result.stderr)

    def test_picker_refuses_redirected_input(self):
        result = run("--pick-interface")
        self.assertEqual(result.returncode, 2)
        self.assertIn("interactive terminal", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_live_view_requires_a_terminal_with_or_without_consent_flag(self):
        for args in (("--interface", "1"), ("--interface", "1", "--authorized")):
            result = run(*args)
            self.assertEqual(result.returncode, 2)
            self.assertIn("redirected capture is disabled", result.stderr)
            self.assertEqual(result.stdout, "")

    def test_live_view_rejects_missing_selector_and_unrecognized_consent(self):
        for args in (("--interface",), ("--interface", "1", "--yes"),
                     ("--interface", "--authorized")):
            result = run(*args)
            self.assertEqual(result.returncode, 2)
            self.assertIn("choose an interface name or number", result.stderr)
            self.assertEqual(result.stdout, "")

    def test_missing_arguments(self):
        result = run()
        self.assertEqual(result.returncode, 2)
        self.assertIn("Usage: wiretap", result.stderr)


class RecordedViewTests(unittest.TestCase):
    def test_columns_use_header_metadata_without_payload(self):
        secret = b"fixture-payload-must-not-print"
        packet = ethernet(ipv4(udp(secret)))
        result = inspect(header() + record(packet, seconds=8, fraction=123456),
                         "--view-recorded")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Time (s) | From | To | Protocol | Length | Summary", result.stdout)
        self.assertIn(f"8.123 | 192.0.2.1 | 198.51.100.2 | UDP | {len(packet)} B",
                      result.stdout)
        self.assertNotIn(secret.decode(), result.stdout)

    def test_short_summaries_describe_only_observed_header_fields(self):
        packets = [ethernet(ipv4(tcp(flags=0x02), protocol=6)),
                   ethernet(ipv4(tcp(flags=0x12), protocol=6)),
                   ethernet(ipv4(tcp(flags=0x11), protocol=6)),
                   ethernet(ipv4(tcp(flags=0x14), protocol=6)),
                   ethernet(ipv4(tcp(flags=0x10), protocol=6)),
                   ethernet(ipv4(udp())), ethernet(ipv4(bytes([8, 0]) + bytes(6), protocol=1))]
        result = inspect(header() + b"".join(record(packet) for packet in packets),
                         "--view-recorded")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("asked to start a TCP connection from port 41000 to port 443.", result.stdout)
        self.assertIn("answered a request to start a TCP connection from port 41000 to port 443.", result.stdout)
        self.assertIn("asked to close a TCP connection from port 41000 to port 443.", result.stdout)
        self.assertIn("reset a TCP connection from port 41000 to port 443.", result.stdout)
        self.assertIn("sent an update on a TCP connection from port 41000 to port 443.", result.stdout)
        self.assertIn("The sender sent a UDP message from port 41000 to port 4321.", result.stdout)
        self.assertIn("can be reached (ping request).", result.stdout)

    def test_generic_explanations_for_short_unknown_and_fragmented_packets(self):
        packets = [
            b"short",
            ethernet(b"", ethertype=0x88B5),
            ethernet(ipv4(udp(b"firstpart"), fragments=0x2000)),
        ]
        result = inspect(header() + b"".join(map(record, packets)), "--view-recorded")
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = result.stdout.splitlines()[1:]
        self.assertIn("This packet is incomplete or could not be interpreted.", rows[0])
        self.assertIn("No further details were identified for this packet.", rows[1])
        self.assertIn("This packet is one piece of a larger packet.", rows[2])

    def test_udp_sentence_in_ipv6_and_safe_fallback_for_short_datagram(self):
        valid = ethernet(ipv6(udp(b"opaque")), 0x86DD)
        short = ethernet(ipv6(udp(b"x", length=24)), 0x86DD)
        result = inspect(header() + record(valid) + record(short), "--view-recorded")
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = result.stdout.splitlines()[1:]
        self.assertIn("The sender sent a UDP message from port 41000 to port 4321.", rows[0])
        self.assertIn("This packet is incomplete or could not be interpreted.", rows[1])

    def test_ipv4_and_ipv6_ping_requests_and_replies(self):
        packets = [
            ethernet(ipv4(bytes([8, 0]) + bytes(6), protocol=1)),
            ethernet(ipv4(bytes([0, 0]) + bytes(6), protocol=1)),
            ethernet(ipv6(bytes([128, 0]) + bytes(6), protocol=58), 0x86DD),
            ethernet(ipv6(bytes([129, 0]) + bytes(6), protocol=58), 0x86DD),
            ethernet(ipv6(bytes([128, 1]) + bytes(6), protocol=58), 0x86DD),
        ]
        result = inspect(header() + b"".join(map(record, packets)), "--view-recorded")
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = result.stdout.splitlines()[1:]
        self.assertTrue(all("can be reached (ping request)." in rows[i] for i in (0, 2)))
        self.assertTrue(all("can be reached (ping reply)." in rows[i] for i in (1, 3)))
        self.assertNotIn("ping request", rows[4])

    def test_truncated_echo_header_is_not_treated_as_a_ping(self):
        packets = [
            ethernet(ipv4(bytes([8, 0]) + bytes(5), protocol=1)),
            ethernet(ipv6(bytes([129, 0]) + bytes(5), protocol=58), 0x86DD),
        ]
        result = inspect(header() + b"".join(map(record, packets)), "--view-recorded")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.count("This packet is incomplete"), 2)
        self.assertNotIn("ping request", result.stdout)
        self.assertNotIn("ping reply", result.stdout)

    def test_saved_dns_address_query_and_other_record_query(self):
        queries = (dns_message(), dns_message(kind=15))
        packets = (ethernet(ipv4(udp(query, destination=53))) for query in queries)
        result = inspect(header() + b"".join(map(record, packets)), "--view-recorded")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("The sender asked DNS for the address of example.com.", result.stdout)
        self.assertIn("The sender asked DNS for records about example.com.", result.stdout)

    def test_saved_dns_rejects_control_bytes_and_short_question(self):
        bad = dns_message(name=dns_wire_name(b"secret\x1b", b"example"))
        packets = [ethernet(ipv4(udp(data, destination=53))) for data in (bad, dns_message()[:-1])]
        result = inspect(header() + b"".join(map(record, packets)), "--view-recorded")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("secret", result.stdout)
        self.assertNotIn("asked DNS", result.stdout)
        self.assertEqual(result.stdout.count("The sender sent a UDP message"), 2)

    def test_saved_dns_answer_is_counted_without_printing_record_data(self):
        answer = dns_resource(dns_wire_name(b"example", b"com"), b"not displayed", kind=16)
        response = dns_message(flags=0x8180, answers=answer, answer_count=1)
        packets = [ethernet(ipv4(udp(data, source=53))) for data in (response, response[:-1])]
        result = inspect(header() + b"".join(map(record, packets)), "--view-recorded")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.count("A DNS server returned 1 answer for example.com."), 1)
        self.assertIn("The sender sent a UDP message", result.stdout)
        self.assertNotIn("not displayed", result.stdout)

    def test_saved_dns_accepts_backward_owner_compression_and_rejects_other_pointers(self):
        question = dns_message(flags=0x8180, answer_count=1)
        self_offset = len(question)
        names = [b"\xc0\x0c", bytes((0xC0, self_offset)), b"\xc0\xff", b"\xc0"]
        packets = []
        for index, name in enumerate(names):
            answer = dns_resource(name, bytes([192, 0, 2, 42])) if index != 3 else name
            packets.append(ethernet(ipv4(udp(question + answer, source=53))))
        result = inspect(header() + b"".join(map(record, packets)), "--view-recorded")
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = result.stdout.splitlines()[1:]
        self.assertIn("A DNS server returned 1 answer for example.com.", rows[0])
        self.assertTrue(all("The sender sent a UDP message" in row for row in rows[1:]))

    def test_dns_negative_replies_and_queries_with_additional_records(self):
        opt = dns_resource(b"\0", b"", kind=41, record_class=1232)
        soa = dns_resource(b"\xc0\x0c", b"private record bytes", kind=6)
        query = dns_message(extra=opt, extra_count=1)
        missing = dns_message(flags=0x8183, authority=soa, authority_count=1)
        server_error = dns_message(flags=0x8182)
        truncated_flag = dns_message(flags=0x8380)
        packets = [ethernet(ipv4(udp(data, destination=53))) for data in
                   (query, missing, server_error, truncated_flag)]
        result = inspect(header() + b"".join(map(record, packets)), "--view-recorded")
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = result.stdout.splitlines()[1:]
        self.assertIn("The sender asked DNS for the address of example.com.", rows[0])
        self.assertIn("A DNS server reported that example.com does not exist.", rows[1])
        self.assertIn("A DNS server could not answer the request for example.com.", rows[2])
        self.assertIn("A DNS server sent an incomplete reply for example.com.", rows[3])
        self.assertNotIn("private record bytes", result.stdout)

    def test_complete_tcp_dns_message_and_segment_only_fallback(self):
        query = dns_message(kind=28)
        framed = struct.pack("!H", len(query)) + query
        packets = [ethernet(ipv6(tcp(flags=0x18, destination=53, payload=data), protocol=6), 0x86DD)
                   for data in (framed, framed[:-1], framed + framed)]
        result = inspect(header() + b"".join(map(record, packets)), "--view-recorded")
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = result.stdout.splitlines()[1:]
        self.assertIn("The sender asked DNS for the address of example.com.", rows[0])
        self.assertTrue(all("TCP connection" in row for row in rows[1:]))
        self.assertNotIn("asked DNS", "\n".join(rows[1:]))

    def test_saved_http_request_displays_only_the_allowlisted_method(self):
        request = (b"GET /private-path?token=sentinel HTTP/1.1\r\n"
                   b"Host: private-host.example\r\nAuthorization: Basic fixture-secret\r\n"
                   b"Cookie: private-cookie\r\n\r\nprivate-body")
        valid = ethernet(ipv4(tcp(flags=0x18, destination=8080, payload=request), protocol=6))
        packets = [valid]
        for line in (b"GET /short HTTP/1.1", b"GET /tab\tpath HTTP/1.1\r\n",
                     b"NOTPUBLIC /somewhere HTTP/1.1\r\n", b"GET /path HTTP/2.0\r\n"):
            packets.append(ethernet(ipv4(tcp(flags=0x18, destination=80, payload=line), protocol=6)))
        result = inspect(header() + b"".join(map(record, packets)), "--view-recorded")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.count("The sender made an HTTP GET request."), 1)
        for secret in ("private-path", "token", "private-host", "fixture-secret",
                       "private-cookie", "private-body", "NOTPUBLIC", "/short"):
            self.assertNotIn(secret, result.stdout)

    def test_saved_http_response_does_not_emit_private_reason_or_headers(self):
        lines = (
            b"HTTP/1.1 404 private-reason\r\nSet-Cookie: fixture-cookie\r\n\r\nprivate-body",
            b"HTTP/1.0 200 \r\n",
            b"HTTP/1.1 402 no terminator",
            b"HTTP/1.1 4xx Invalid\r\n",
            b"HTTP/1.1 404 unsafe\x1b\r\n",
        )
        packets = [ethernet(ipv6(tcp(flags=0x18, payload=line, source=80), protocol=6), 0x86DD)
                   for line in lines]
        result = inspect(header() + b"".join(map(record, packets)), "--view-recorded")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("An HTTP server replied with status 404 (the requested item was not found).", result.stdout)
        self.assertIn("An HTTP server replied with status 200 (the request succeeded).", result.stdout)
        self.assertEqual(result.stdout.count("An HTTP server replied"), 2)
        for secret in ("private-reason", "fixture-cookie", "private-body", "unsafe"):
            self.assertNotIn(secret, result.stdout)

    def test_http_standard_and_unfamiliar_status_codes_get_safe_meanings(self):
        packets = [ethernet(ipv4(tcp(flags=0x18, source=80,
                                    payload=f"HTTP/1.1 {code} \r\n".encode()), protocol=6))
                   for code in (401, 302, 499, 599)]
        result = inspect(header() + b"".join(map(record, packets)), "--view-recorded")
        for code, meaning in ((401, "sign-in is required"), (302, "the server indicated a redirect"),
                              (499, "the server reported a request problem"),
                              (599, "the server reported a problem")):
            self.assertIn(f"status {code} ({meaning}).", result.stdout)

    def test_saved_tls_requires_complete_clienthello_vectors(self):
        valid = tls_hello(tls_extension(43, b"\x02\x03\x04"))
        wrong_handshake = valid[:5] + b"\x02" + valid[6:]
        malformed_extension = tls_hello(b"\0\x2b\0\x04\x02")
        candidates = (valid, valid[:-1], wrong_handshake, malformed_extension,
                      tls_hello(suites=b"\x13"), tls_hello(compression=b""))
        packets = [ethernet(ipv4(tcp(flags=0x18, payload=data), protocol=6)) for data in candidates]
        result = inspect(header() + b"".join(map(record, packets)), "--view-recorded")
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = result.stdout.splitlines()[1:]
        self.assertIn("The sender requested a secure connection (TLS ClientHello).", rows[0])
        self.assertTrue(all("TCP connection" in row for row in rows[1:]))

    def test_saved_tls_prints_only_one_validated_advertised_hostname(self):
        site = tls_host_extension(b"www.example.com")
        valid = tls_hello(tls_extension(16, b"fixture-private-alpn") + site, session=b"fixture-session")
        candidates = (valid, tls_hello(site + site), tls_hello(tls_host_extension(b"a\x1b.example")),
                      tls_hello(tls_host_extension(b"a..example")), tls_hello(tls_host_extension(b"192.0.2.1")),
                      tls_hello(tls_host_extension(b".invalid")), tls_hello(tls_host_extension(b"-no.example")))
        packets = [ethernet(ipv6(tcp(flags=0x18, payload=data), protocol=6), 0x86DD) for data in candidates]
        result = inspect(header() + b"".join(map(record, packets)), "--view-recorded")
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = result.stdout.splitlines()[1:]
        self.assertIn("requested a secure connection and advertised www.example.com as its site.", rows[0])
        self.assertTrue(all("TCP connection" in row for row in rows[1:]))
        self.assertNotIn("fixture-private-alpn", result.stdout)
        self.assertNotIn("fixture-session", result.stdout)

    def test_tls_encrypted_hello_does_not_label_an_outer_name_as_the_site(self):
        name = tls_host_extension(b"cover.example")
        encrypted_marker = tls_extension(0xFE0D, b"opaque-fixture")
        packets = [ethernet(ipv4(tcp(flags=0x18, payload=tls_hello(extensions)), protocol=6))
                   for extensions in (name + encrypted_marker, encrypted_marker + name)]
        result = inspect(header() + b"".join(map(record, packets)), "--view-recorded")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.count("secure connection, but the site name is uncertain."), 2)
        self.assertNotIn("cover.example", result.stdout)
        self.assertNotIn("opaque-fixture", result.stdout)

    def test_only_the_explicit_saved_view_renders_application_metadata(self):
        data = header() + record(ethernet(ipv4(udp(dns_message(), destination=53))))
        for args in ((), ("--summary",)):
            result = inspect(data, *args)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn("example.com", result.stdout)
        viewed = inspect(data, "--view-recorded")
        self.assertIn("asked DNS for the address of example.com.", viewed.stdout)

    def test_application_summary_respects_vlan_ip_options_and_ipv6_fragment_bounds(self):
        payload = udp(dns_message(), destination=53)
        v4_vlan = ethernet(struct.pack("!HH", 7, 0x0800)
                           + ipv4(payload, options=bytes(4)), 0x8100)
        v6_hop = ethernet(ipv6(bytes((17, 0)) + bytes(6) + payload, protocol=0), 0x86DD)
        v6_frag = ethernet(ipv6(bytes((17, 0, 0, 1)) + bytes(4) + payload, protocol=44), 0x86DD)
        duplicate = (bytes((44, 0, 0, 1)) + bytes(4) + bytes((17, 0, 0, 0))
                     + bytes(4) + payload)
        v6_dup = ethernet(ipv6(duplicate, protocol=44), 0x86DD)
        result = inspect(header() + b"".join(map(record, (v4_vlan, v6_hop, v6_frag, v6_dup))),
                         "--view-recorded")
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = result.stdout.splitlines()[1:]
        self.assertTrue(all("asked DNS for the address of example.com." in row for row in rows[:2]))
        self.assertIn("This packet is one piece of a larger packet.", rows[2])
        self.assertIn("This packet is incomplete or could not be interpreted.", rows[3])
        self.assertNotIn("example.com", "\n".join(rows[2:]))

    def test_every_captured_prefix_is_safe_and_never_advertises_partial_names(self):
        frames = [
            ethernet(ipv4(udp(dns_message(), destination=53))),
            ethernet(ipv4(tcp(flags=0x18, destination=80, payload=b"GET /private HTTP/1.1\r\n"),
                          protocol=6)),
            ethernet(ipv6(tcp(flags=0x18, payload=tls_hello(tls_host_extension(b"tls.example"))),
                          protocol=6), 0x86DD),
        ]
        records = [record(frame[:length], original=len(frame))
                   for frame in frames for length in range(len(frame))]
        result = inspect(header() + b"".join(records), "--view-recorded")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(result.stdout.splitlines()), len(records) + 1)
        for forbidden in ("example.com", "tls.example", "/private", "HTTP GET", "advertised"):
            self.assertNotIn(forbidden, result.stdout)

    def test_only_the_start_of_a_transport_message_can_define_its_protocol(self):
        dns_like = udp(dns_message(), destination=4321)
        http_like = tcp(flags=0x18, payload=b"other-data: GET /path HTTP/1.1\r\n")
        hello_like = tcp(flags=0x18, payload=b"\xff" + tls_hello(tls_host_extension(b"other.example")))
        packets = [ethernet(ipv4(dns_like)),
                   ethernet(ipv4(http_like, protocol=6)),
                   ethernet(ipv4(hello_like, protocol=6))]
        result = inspect(header() + b"".join(map(record, packets)), "--view-recorded")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("UDP message", result.stdout)
        self.assertEqual(result.stdout.count("TCP connection"), 2)
        for hidden in ("asked DNS", "HTTP GET", "other.example"):
            self.assertNotIn(hidden, result.stdout)

    def test_demo_generator_exercises_the_documented_cli(self):
        demo = Path(__file__).resolve().parent.parent / "examples" / "make_demo.py"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "example.pcap"
            generated = subprocess.run([sys.executable, str(demo), "--protocol-summaries", str(path)],
                                       capture_output=True, text=True, check=False, timeout=5)
            self.assertEqual(generated.returncode, 0, generated.stderr)
            result = run("--view-recorded", path)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("asked DNS for the address of example.com.", result.stdout)
        self.assertIn("made an HTTP GET request.", result.stdout)
        self.assertIn("advertised example.com as its site.", result.stdout)

    def test_nanos_and_missing_endpoints(self):
        result = inspect(header(nano=True, linktype=12345) +
                         record(b"synthetic", seconds=5, fraction=456789123, original=11),
                         "--view-recorded")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("5.456 | - | - | Unknown | 11 B", result.stdout)
        self.assertIn("11 B (9 B captured) | This packet is incomplete", result.stdout)


class CaptureTests(unittest.TestCase):
    def test_classic_header_encodings(self):
        for order, endian in (("<", "little"), (">", "big")):
            for nano, precision in ((False, "microsecond"), (True, "nanosecond")):
                with self.subTest(order=order, nano=nano):
                    result = inspect(header(order, nano=nano, snaplen=1024))
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn(f"{endian}-endian | {precision} timestamps", result.stdout)
                    self.assertIn("snapshot 1024 bytes | link type 1", result.stdout)

    def test_empty_and_short_file_headers(self):
        for data in (b"", header()[:23]):
            result = inspect(data)
            self.assertEqual(result.returncode, 1)
            self.assertIn("Incomplete PCAP file header", result.stderr)

    def test_unsupported_format_or_version(self):
        bad = b"\x0a\x0d\x0d\x0a" + bytes(20)
        self.assertIn("Not a classic PCAP", inspect(bad).stderr)
        self.assertIn("Unsupported PCAP version", inspect(header(version=(2, 3))).stderr)

    def test_rejects_zero_snapshot_length(self):
        result = inspect(header(snaplen=0))
        self.assertEqual(result.returncode, 1)
        self.assertIn("Invalid PCAP capture length limit", result.stderr)

    def test_missing_capture_file(self):
        with tempfile.TemporaryDirectory() as directory:
            result = run(Path(directory) / "missing.pcap")
        self.assertEqual(result.returncode, 1)
        self.assertIn("Cannot open capture file", result.stderr)


    def test_reads_records_in_both_byte_orders(self):
        for order in ("<", ">"):
            result = inspect(header(order) + record(b"sample", order) + record(b"", order))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Packets read: 2", result.stdout)

    def test_reports_incomplete_record_by_index(self):
        for tail, problem in ((record(b"")[:15], "Incomplete packet header"),
                              (record(b"abc")[:-1], "Incomplete packet bytes")):
            result = inspect(header() + record(b"sample") + tail)
            self.assertEqual(result.returncode, 1)
            self.assertIn(f"Packet 2: {problem}", result.stderr)

    def test_rejects_inconsistent_and_unbounded_record_lengths(self):
        for capture in (header(snaplen=4) + record(b"sample"),
                        header() + record(b"sample", original=4)):
            result = inspect(capture)
            self.assertEqual(result.returncode, 1)
            self.assertIn("Invalid packet lengths", result.stderr)
        size = 16 * 1024 * 1024 + 1
        result = inspect(header(snaplen=size) + struct.pack("<IIII", 1, 0, size, size))
        self.assertEqual(result.returncode, 1)
        self.assertIn("16 MiB per-packet limit", result.stderr)


    def test_decimal_timestamp_keeps_file_precision(self):
        for nano, stamp in ((False, "11.000123"), (True, "11.000000123")):
            result = inspect(header(nano=nano) + record(b"", seconds=11, fraction=123))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(f"1 | {stamp} s", result.stdout)

    def test_rejects_fraction_outside_precision(self):
        result = inspect(header() + record(b"", fraction=1000000))
        self.assertEqual(result.returncode, 1)
        self.assertIn("Invalid fractional packet timestamp", result.stderr)


    def test_preview_limit_does_not_skip_validation(self):
        data = header() + record(b"", seconds=1) + record(b"", seconds=2)
        result = inspect(data, "--limit", "1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Showing first 1 of 2 packets", result.stdout)
        self.assertNotIn("2 | 2.000000 s", result.stdout)
        self.assertIn("Packet 3: Incomplete packet header", inspect(data + b"x", "--limit", "1").stderr)

    def test_rejects_invalid_preview_limits(self):
        for limit in ("", "0", "-2", "12x", "18446744073709551616"):
            result = run("--limit", limit, "test.pcap")
            self.assertEqual(result.returncode, 2)
            self.assertIn("positive whole number", result.stderr)


    def test_shows_ethernet_endpoints_and_type(self):
        result = inspect(header() + record(ethernet()))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Ethernet 02:00:00:00:00:01 -> 02:00:00:00:00:02", result.stdout)
        self.assertIn("type 0x0800", result.stdout)

    def test_marks_short_and_unsupported_link_headers(self):
        result = inspect(header() + record(ethernet()[:13]))
        self.assertIn("truncated Ethernet header", result.stdout)
        result = inspect(header(linktype=147) + record(ethernet()))
        self.assertIn("unsupported link type", result.stdout)
        self.assertNotIn("Ethernet 02", result.stdout)


    def test_decodes_up_to_two_vlan_tags(self):
        tags = struct.pack("!HHHH", 0xA02A, 0x8100, 13, 0x0800)
        result = inspect(header() + record(ethernet(tags, 0x88A8)))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("VLAN 42 | VLAN 13 | type 0x0800", result.stdout)

    def test_marks_short_vlan_tags(self):
        result = inspect(header() + record(ethernet(bytes(3), 0x8100)))
        self.assertIn("truncated VLAN tag", result.stdout)


    def test_describes_ipv4_addresses_and_fragments(self):
        result = inspect(header() + record(ethernet(ipv4(fragments=1))))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("IPv4 192.0.2.1 -> 198.51.100.2", result.stdout)
        self.assertIn("fragment", result.stdout)

    def test_explains_invalid_and_short_ipv4_headers(self):
        for packet, label in ((bytes(19), "truncated IPv4 header"),
                              (ipv4(total=19), "invalid IPv4 header"),
                              (ipv4(options=bytes(4))[:-1], "truncated IPv4 options"),
                              (ipv4(total=24, protocol=253), "truncated IPv4 packet")):
            with self.subTest(label=label):
                result = inspect(header() + record(ethernet(packet)))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(label, result.stdout)


    def test_describes_ipv6_endpoints(self):
        result = inspect(header() + record(ethernet(ipv6(protocol=59), 0x86DD)))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("IPv6 2001:db8::1 -> 2001:db8::2", result.stdout)
        self.assertIn("IP protocol 59", result.stdout)

    def test_explains_invalid_and_short_ipv6_headers(self):
        for packet, label in ((bytes(39), "truncated IPv6 header"),
                              (bytes(40), "invalid IPv6 header"),
                              (ipv6(length=8, protocol=253), "truncated IPv6 packet")):
            with self.subTest(label=label):
                result = inspect(header() + record(ethernet(packet, 0x86DD)))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(label, result.stdout)


    def test_shows_udp_ports_without_payload(self):
        payload = udp(b"synthetic marker")
        for frame in (ethernet(ipv4(payload)), ethernet(ipv6(payload), 0x86DD)):
            result = inspect(header() + record(frame))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("UDP 41000 -> 4321", result.stdout)
            self.assertNotIn("synthetic marker", result.stdout)

    def test_respects_ip_boundaries_and_later_fragments(self):
        for payload in (ipv4(udp(), fragments=1), ipv4(udp(), total=20)):
            result = inspect(header() + record(ethernet(payload)))
            self.assertNotIn("41000 -> 4321", result.stdout)

    def test_explains_udp_header_and_length_issues(self):
        for payload, label in ((udp()[:7], "truncated UDP header"),
                               (udp(length=7), "invalid UDP length"),
                               (udp(length=12), "invalid UDP length")):
            with self.subTest(label=label):
                result = inspect(header() + record(ethernet(ipv4(payload))))
                self.assertIn(label, result.stdout)


    def test_shows_tcp_ports_and_standard_flags(self):
        result = inspect(header() + record(ethernet(ipv4(tcp(), protocol=6))))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("TCP 41000 -> 443 [SYN,ACK]", result.stdout)

    def test_explains_invalid_and_short_tcp_headers(self):
        cases = ((tcp()[:-1], "truncated TCP header"),
                 (tcp(offset=4), "invalid TCP header length"),
                 (tcp(offset=6), "invalid TCP header length"))
        for data, label in cases:
            with self.subTest(label=label):
                result = inspect(header() + record(ethernet(ipv4(data, protocol=6))))
                self.assertIn(label, result.stdout)
                self.assertNotIn("41000 -> 443", result.stdout)


    def test_labels_ping_for_ipv4_and_ipv6(self):
        ping4 = ipv4(bytes((8, 0)) + bytes(6), protocol=1)
        ping6 = ipv6(bytes((129, 0)) + bytes(6), protocol=58)
        result = inspect(header() + record(ethernet(ping4)) + record(ethernet(ping6, 0x86DD)))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ICMP echo request (ping) type 8 code 0", result.stdout)
        self.assertIn("ICMPv6 echo reply (ping) type 129 code 0", result.stdout)

    def test_marks_short_icmp_header(self):
        result = inspect(header() + record(ethernet(ipv4(bytes(3), protocol=1))))
        self.assertIn("truncated ICMP header", result.stdout)


    def test_ipv6_walks_common_extension_headers_to_udp(self):
        hop = bytes((60, 0)) + bytes(6)
        dest = bytes((17, 0)) + bytes(6)
        frame = ethernet(ipv6(hop + dest + udp(), protocol=0), 0x86DD)
        result = inspect(header() + record(frame))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("UDP 41000 -> 4321", result.stdout)

    def test_ipv6_later_fragment_does_not_decode_transport(self):
        fragment = struct.pack("!BBHI", 17, 0, 8, 1)
        frame = ethernet(ipv6(fragment + udp(), protocol=44), 0x86DD)
        result = inspect(header() + record(frame))
        self.assertIn("fragment", result.stdout)
        self.assertNotIn("41000 -> 4321", result.stdout)

    def test_ipv6_extension_bounds(self):
        hop = bytes((0, 0)) + bytes(6)
        frame = ethernet(ipv6(hop * 9 + udp(), protocol=0), 0x86DD)
        result = inspect(header() + record(frame))
        self.assertIn("more than eight IPv6 extension headers", result.stdout)
        frame = ethernet(ipv6(hop[:-1], protocol=0), 0x86DD)
        result = inspect(header() + record(frame))
        self.assertIn("truncated IPv6 extension header", result.stdout)


    def test_ipv6_compression_handles_ties_ending_runs_and_unspecified(self):
        addresses = (
            ("00000000000100000000000200030004", "::1:0:0:2:3:4"),
            ("20010db8000100020000000000000000", "2001:db8:1:2::"),
            ("00000000000000000000000000000000", "::"),
            ("00010000000200030004000500060007", "1:0:2:3:4:5:6:7"),
        )
        for source, expected in addresses:
            data = ipv6(protocol=59)
            data = data[:8] + bytes.fromhex(source) + data[24:]
            result = inspect(header() + record(ethernet(data, 0x86DD)))
            self.assertIn(f"IPv6 {expected} -> 2001:db8::2", result.stdout)


    def test_counts_metadata_for_rows_not_displayed(self):
        frame = ethernet(ipv4(udp()))
        ping = ethernet(ipv4(bytes((8, 0)) + bytes(6), protocol=1))
        data = header() + record(frame) + record(frame, original=len(frame) + 12) + record(ping)
        result = inspect(data, "--limit", "1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"UDP: 2 packets, {2 * len(frame)} captured bytes", result.stdout)
        self.assertIn(f"ICMP: 1 packet, {len(ping)} captured bytes", result.stdout)
        self.assertIn("Partially captured: 1 packet", result.stdout)
        self.assertIn("Packets read: 3", result.stdout)


    def test_summary_does_not_display_addresses_or_packet_rows(self):
        result = inspect(header() + record(ethernet(ipv4(udp()))), "--summary")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("UDP: 1 packet", result.stdout)
        self.assertNotIn("192.0.2.1", result.stdout)
        self.assertNotIn("Showing first", result.stdout)

    def test_summary_still_validates_file_and_rejects_conflicting_options(self):
        result = inspect(header() + b"x", "--summary")
        self.assertEqual(result.returncode, 1)
        self.assertIn("Incomplete packet header", result.stderr)
        result = inspect(header(), "--summary", "--limit", "1")
        self.assertEqual(result.returncode, 2)

    def test_end_of_options_allows_a_dash_prefixed_path(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "-test.pcap").write_bytes(header())
            result = subprocess.run([EXE, "--", "-test.pcap"], cwd=directory,
                                    capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Packets read: 0", result.stdout)


    def test_demo_generator_creates_readable_capture_without_overwrite(self):
        generator = Path(__file__).resolve().parents[1] / "examples" / "make_demo.py"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "demo.pcap"
            command = [sys.executable, str(generator), str(path)]
            result = subprocess.run(command, capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            summary = run("--summary", path)
            self.assertEqual(summary.returncode, 0, summary.stderr)
            self.assertIn("Packets read: 3", summary.stdout)
            for protocol in ("UDP", "TCP", "ICMP"):
                self.assertIn(f"{protocol}: 1 packet", summary.stdout)
            result = subprocess.run(command, capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 1)
            self.assertIn("Not overwriting", result.stderr)


    def test_raw_ip_capture_files_use_no_ethernet_header(self):
        for linktype, blob, family in ((101, ipv4(udp()), "IPv4"),
                                       (101, ipv6(udp()), "IPv6"),
                                       (228, ipv4(udp()), "IPv4"),
                                       (229, ipv6(udp()), "IPv6")):
            with self.subTest(linktype=linktype, family=family):
                result = inspect(header(linktype=linktype) + record(blob))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(family, result.stdout)
                self.assertIn("UDP 41000 -> 4321", result.stdout)
                self.assertNotIn("Ethernet", result.stdout)


    @unittest.skipUnless(LIST_TEST, "frame-list executable was not provided")
    def test_frame_list_capacity_order_and_overflow_from_pcap(self):
        frame = ethernet(ipv4(udp()))
        blob = header() + b"".join(
            record(frame, original=len(frame) + i) for i in range(67)
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "buffer.pcap"
            path.write_bytes(blob)
            result = subprocess.run([LIST_TEST, str(path)], capture_output=True,
                                    text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
