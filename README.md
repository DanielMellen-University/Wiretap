# Wiretap

Wiretap is a small C tool for understanding packet captures without having to learn a full network analyzer. It can read saved files or show a short, explicitly authorized view of your own local traffic.

## Build

Use a C11 compiler and CMake 3.20 or newer:

~~~sh
cmake -S . -B build
cmake --build build --config Release
~~~

Run `wiretap --help` from the build output (`build/wiretap` with a typical Linux generator, or `build/Release/wiretap.exe` with Visual Studio).

## Try a sample

Python 3 generates a small fake capture. It does not connect to a network, need administrator access, or overwrite an existing file.

~~~sh
python3 examples/make_demo.py demo.pcap
./build/wiretap demo.pcap
./build/wiretap --summary demo.pcap
~~~

On Windows, use `py -3 examples/make_demo.py demo.pcap` and `.\build\Release\wiretap.exe demo.pcap` with Visual Studio. To run the test suite on either system, install Python 3 at configure time and run `ctest --test-dir build -C Release --output-on-failure`.

The preview shows up to 25 packet rows by default. Use `--limit 100` to show more or `--summary` for aggregate protocol counts without addresses. Both still read the entire file and report corruption even past the last displayed packet.

### What to expect

- **Classic PCAP 2.4:** both byte orders and both timestamp precisions. PCAPNG is not supported. If exporting from another analyzer, select classic PCAP with Ethernet or raw IP framing.
- **Metadata only:** the ordinary preview shows capture time, lengths, Ethernet/VLAN, IP addresses and transport headers. The explicit saved packet view also reads a few protocol fields for its sentences (see below). Wiretap does not reassemble packets, verify checksums, decrypt traffic, or start local capture unless you select it explicitly.
- **Captured vs. original:** the first byte count is what's saved in the file. It can be below the original packet size if the capture only kept part of each packet. A file ending inside a record is instead an error, reported by packet number.
- **Memory and privacy:** packets above 16 MiB are rejected; one reusable packet buffer is used. Packet contents never leave your computer. A preview can show real network addresses, so share the summary or synthetic demo when appropriate.

Configure with `-DBUILD_TESTING=OFF` to build just the app without Python.

## Pick an interface and watch local packets

Run `./build/wiretap` in a Linux terminal (`.\build\Release\wiretap.exe` in a Windows terminal). A network interface is the connection your computer uses, such as Wi-Fi, Ethernet, or Loopback (this computer talking to itself).

1. Use Up/Down to pick a row and Enter to select it. This does not start capture.
2. Press Y only if you own the local interface or have permission to observe it. Q cancels.
3. Each row shows elapsed time, endpoints, protocol, packet length, and a short header summary. Press **/** to type a filter, **Enter** to apply, and **Esc** to clear it. **Space** pauses or resumes; paused packets are not kept. **Q** (outside the filter bar) or **Ctrl+C** exits.

Use `wiretap --list-interfaces` for a numbered text list or `wiretap --interface 2` to jump to the consent prompt for row 2. Exact interface labels also work when unique; use numbers if a name matches multiple entries. `--interface 2 --authorized` explicitly confirms permission when launching in a terminal. `--pick-interface` is a preview-only picker that never captures.

Try `dns`, `tcp`, `192.168.1.5`, `2001:db8::1`, or `port 443`. Spaces combine conditions, so `tcp port 443` requires both; addresses and ports match either endpoint. `udp`, `icmp`, `icmpv6`, `ipv4`, and `ipv6` also work. `dns` matches TCP or UDP on conventional port 53 from header metadata, not decoded contents. An invalid edit keeps the previous filter and shows an example.

The filter updates the recent rows and new arrivals. Capture still stops after three seconds or 128 reads, whichever comes first. For up to 15 seconds after capture stops you can filter the recent list without reading any more packets. The terminal view keeps at most 16 header summaries in memory while it is open, including rows not shown by the current filter so Esc can restore them. It does not store application bytes, save or send these rows, or permit redirected live input or output. Terminal recording software can still observe what you see.

Linux accepts one interface with verified Ethernet-compatible framing, including loopback. IP-only tunnels and interfaces whose framing cannot be verified are not selectable. Windows uses one local IPv4 address; use a terminal that supports screen updates, such as Windows Terminal.

If capture is denied and you are authorized, use `sudo ./build/wiretap` on Linux, or open **Windows Terminal → Run as administrator** and run `.\build\Release\wiretap.exe` from the repo folder. Wiretap never elevates itself.

## Read plain-English summaries from a saved capture

Use a saved capture you are authorized to inspect. This command never opens a network interface:

~~~sh
python3 examples/make_demo.py --protocol-summaries summaries.pcap
./build/wiretap --view-recorded summaries.pcap
~~~

The last column explains TCP connections, UDP messages and IPv4/IPv6 pings. It can also identify DNS questions and replies (UDP or a single complete TCP message on port 53), HTTP/1.0 or HTTP/1.1 methods and status codes, and the advertised TLS site name from a complete ClientHello in the first TLS record. These are observations, not proof of who controls a site or whether a connection completed.

Only the saved view reads these application fields. It never displays HTTP paths, query strings, headers, credentials, reasons supplied by the server, or bodies. It does not display DNS resource data or TLS session values. DNS and TLS names can still be sensitive; review the output before sharing it. A possible encrypted ClientHello cover name is not displayed. Split messages, other HTTP versions, invalid names, and malformed data fall back to a generic transport or packet sentence.

The parsers use bounded message framing for [DNS](https://www.rfc-editor.org/rfc/rfc1035), [HTTP/1](https://www.rfc-editor.org/rfc/rfc9112), and [TLS ClientHello and server names](https://www.rfc-editor.org/rfc/rfc6066).

## Inspect a packet in a saved capture

Use a classic PCAP you are authorized to inspect. Select its original,
one-based record number, not its row in a filtered list:

~~~sh
./build/wiretap --inspect-record 2 summaries.pcap
./build/wiretap --inspect-record 2 --field 3 --show-bytes summaries.pcap
~~~

The ordinary detail view lists recognized link, network and transport
headers, their fields, and what each field means. This includes Ethernet,
up to two VLAN tags, Ethernet/IPv4 ARP, IPv4 and IPv6 (including raw IP),
selected IPv6 extensions, TCP, UDP, ICMP, and ICMPv6. It does not
reassemble fragments, decode application data, or verify checksums.
Later fragments and unsupported framing are explained without guessing
their headers. The [IPv4](https://www.rfc-editor.org/info/rfc791/),
[IPv6](https://www.rfc-editor.org/info/rfc8200/) and
[TCP](https://www.rfc-editor.org/info/rfc9293/) specifications describe
the corresponding header formats.

Field numbers appear beside each field. `--field` marks one field and
its zero-based, half-open byte range: for example, `[12,14)` means bytes
12 and 13. An incomplete field is not interpreted. If the original
packet was longer than the record, the view shows the first missing byte
separately from protocol-length issues. A file that ends inside a PCAP
record is an error, not a valid shortened packet.

Raw data is hidden by default. `--show-bytes` requires both terminal input
and output and a fresh **Y** before any saved file is read. On POSIX it
requires matching terminal endpoints and `TERM=xterm` or
`TERM=xterm-256color`; Linux also requires a pseudoterminal, not a direct
virtual console. On Windows, enabling virtual-terminal screen updates
must succeed. Unsupported or unknown terminals refuse the raw mode
before opening the file.

The temporary screen has a bounded hex/ASCII prefix. Brackets identify the
selected field bytes in hex. Nonprintable ASCII, control bytes, and bytes
above ASCII are printed as dots in the ASCII column. **Q**, **Esc** or
**Enter** closes the raw screen; it also closes automatically. Raw data can
be private even in this limited view, and external terminal recording can
still see it. Wiretap does not save or send these bytes, and redirected
raw output is refused.

The inspector reads at most 1,024 saved record headers, 64 KiB per saved
record, and 1 MiB of saved packet bodies in total. It does not read past
the selected record. The raw screen displays at most the first 256
saved bytes of that record, and fewer if the terminal is short. It is
available only for saved files, not live capture; the live header-only
view and its consent remain unchanged.

## Follow a conversation in a saved capture

Use a classic PCAP file you have permission to inspect. Run `wiretap --follow summaries.pcap`, pick a packet with **Up/Down**, then press **Enter**. The first screen lists TCP, UDP, and echo packets that can be grouped; the conversation page shows both directions in timestamp order. **Esc** goes back and **Q** quits.

The two endpoints are labeled A and B. Wiretap matches TCP/UDP by IP address and port, or echo pings by address and identifier. Different protocols, address families and VLANs stay separate. Reused address/port pairs are treated as one group; this is not TCP session tracking or stream reassembly. Fragmented, unrecognized and incomplete headers are skipped.

**Space** toggles limited text for the current conversation only. It can show redacted HTTP/1 request/status lines and allowlisted FTP/SMTP control tokens. Targets, reasons, headers, arguments, bodies and other byte content stay hidden. This mode never opens a network interface, writes a capture, or sends data.

Without a terminal, use `wiretap --follow-record 3 summaries.pcap` to follow original PCAP packet number 3 with metadata only. Numbers count all records, including packets omitted by the selector. The offline follow modes scan at most the first 4,096 records or 64 MiB of captured data. A scan-limit notice means there might be additional matches later in the file.

## See which hosts and conversations moved the most data

After consenting to existing local capture, press **B** for bandwidth totals and **S** to alternate bytes and packet count. **B** or **Esc** returns to packet rows. This uses kept IP headers from the same three-second / 128-read capture; it does not extend capture, include paused packets, or apply the row filter to its totals. Live labels are numeric IP addresses only. If Wiretap cannot establish the selected interface's local address scope, the live ranking is unavailable instead of guessing.

For a saved PCAP you are authorized to inspect:

~~~sh
./build/wiretap --bandwidth --local 192.0.2.1 summaries.pcap
./build/wiretap --bandwidth --packets --local 192.0.2.1 summaries.pcap
~~~

Set `--local` to a numeric address belonging to the machine you want to count; repeat it to include multiple addresses. With local scope, a packet must join one local and one remote unicast IP to count. Without it, both distinct observed IP endpoints receive the packet's totals, so host rows do not sum to the volume of distinct packets. Conversation numbers count both directions once per packet and use the same TCP, UDP and echo grouping as **Follow**. Values are totals in original record bytes, not rates; malformed transport headers can contribute to a host when its IP header is present, but not to a conversation.

The saved view stops at 4,096 records or 64 MiB of captured bodies. It can annotate an address with an observed direct DNS A or AAAA answer from a complete saved packet; missing, conflicting or unsupported answers leave the numeric address. A label is not verified identity. There are no DNS lookups, payload-text displays, or new capture permissions in this view. Share a synthetic report instead of one with private addresses or names.

## Short local diagnostic

This mode is optional. Only monitor a local interface you own or are authorized to observe. Use `--capture-summary <local-interface> --authorized`. Choose a single interface name on Linux, or a specific local IPv4 address on Windows. For the interactive picker and packet rows, run Wiretap with no arguments instead.

The [Linux packet socket](https://man7.org/linux/man-pages/man7/packet.7.html) and [Windows IP-level receive mode](https://learn.microsoft.com/en-us/windows/win32/winsock/sio-rcvall) require OS permission. Wiretap does not elevate itself, transmit packets, or request promiscuous reception. It stops after three seconds or 128 reads, retains at most 64 metadata observations, and prints aggregate counts only. It does not save frames or retain payloads. Linux keeps ordinary inbound-to-host and outbound observations; Windows keeps IPv4 packets whose source or destination is the selected local address. If permission is unavailable, the sample file and offline preview do not need it.

CI exercises every summary with synthetic saved frames, including truncated captures, malformed message lengths and a check that the live row renderer stays header-only. Linux fixtures also exercise consent, filtering retained and newly arriving synthetic rows, clearing, pause, and review in a terminal without opening a socket. Unknown and mismatched frame types do not reach the renderer.
