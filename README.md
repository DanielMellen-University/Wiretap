# Wiretap

[![Wiretap CI](https://github.com/DanielMellen-University/Wiretap/actions/workflows/ci.yml/badge.svg)](https://github.com/DanielMellen-University/Wiretap/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Wiretap is a small C11 terminal tool that explains packet captures in plain English. Point it at a saved classic PCAP file and it shows who talked to whom, which protocol each packet used, and what common packets were trying to do, without the column-by-column detail of a full network analyzer.

It can also show a short view of traffic on your own local interface, but only after you pick the interface and confirm you have permission. Saved files are the main path: they need no administrator access and never touch the network.

## Demo

![Wiretap explaining a synthetic capture, then ranking its hosts by bytes](docs/demo.gif)

The recording runs the real program on the synthetic capture from `examples/make_demo.py`. Every address in it is from a documentation range, so nothing in the demo came from a real network.

## What it does

- Reads classic PCAP 2.4 files (both byte orders, microsecond or nanosecond timestamps) with Ethernet or raw IP framing.
- Previews packets as time, endpoints, protocol, length, and a one-line summary, or prints aggregate counts with `--summary`.
- Explains saved packets in plain English, including DNS questions, HTTP methods and status codes, and the site name in a TLS ClientHello, while keeping paths, headers, and bodies hidden.
- Groups a saved capture into conversations you can follow in timestamp order.
- Explains a saved packet's layers and fields in the [packet detail view](docs/packet-detail.md).
- Opens [saved captures](docs/saved-captures.md) in classic PCAP format. Saving is explicit; files may contain payloads.
- Ranks hosts and conversations by bytes or packet count for a saved capture, and during a short local capture.
- Offers a consent-first local view with filters by protocol, address, or port. Capture stops after three seconds or 128 reads.
- Runs on Linux and Windows from one C11 codebase, built with CMake and checked by CI on both systems.

## New here?

Run `wiretap --intro` for a one-screen beginner guide, shown only when
you ask. In any view, `?` opens plain-English help with a glossary
(IP address, port, protocol, packet), and the key bar at the bottom
lists the keys that work there. Opening a saved capture needs no
administrator access; only live capture may ask for it.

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

### Sample output

The synthetic sample prints three packets and then, with `--summary`, their totals:

```text
1 | 1.000000 s | captured 42 / original 42 bytes | Ethernet 02:00:00:00:00:01 -> 02:00:00:00:00:02 | type 0x0800 | IPv4 192.0.2.1 -> 198.51.100.2 | UDP 41000 -> 4321
2 | 1.001000 s | captured 54 / original 54 bytes | Ethernet 02:00:00:00:00:01 -> 02:00:00:00:00:02 | type 0x0800 | IPv4 192.0.2.1 -> 198.51.100.2 | TCP 41000 -> 443 [SYN]
3 | 1.002000 s | captured 42 / original 42 bytes | Ethernet 02:00:00:00:00:01 -> 02:00:00:00:00:02 | type 0x0800 | IPv4 192.0.2.1 -> 198.51.100.2 | ICMP echo request (ping) type 8 code 0
```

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

The saved view is the only mode that reads application fields, and it reads a short allowlist: DNS names, HTTP methods and status codes, and TLS site names. Everything else stays hidden. See [Privacy and limits](docs/privacy-and-limits.md) for the full list.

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

## How it is put together

```mermaid
flowchart LR
    file[Saved PCAP file] --> capture[capture.c<br/>PCAP reader]
    iface[Local interface] --> live[live_linux.c / live_windows.c<br/>short authorized capture]
    capture --> packet[packet.c<br/>Ethernet, VLAN, IP, TCP, UDP, ICMP headers]
    live --> packet
    packet --> summary[summary.c and app_summary.c<br/>plain-English sentences]
    packet --> conv[conversation.c<br/>grouping and follow view]
    packet --> bw[bandwidth.c<br/>host and conversation totals]
    summary --> view[view.c, picker.c, terminal.c<br/>terminal screens]
    conv --> view
    bw --> view
    main[main.c<br/>command dispatch] --> capture
    main --> live
    main --> view
```

`main.c` picks a mode and hands off. Saved files and local capture both end up as parsed headers from `packet.c`, so the summaries, conversation grouping, and bandwidth totals work the same way for both. The terminal code only renders what those layers produce. A module-by-module map is in [docs/architecture.md](docs/architecture.md).

## Project status

This source builds Wiretap 1.0.0. Use the synthetic sample to try saved-file previews, plain-English summaries, packet detail, conversation follow, and bandwidth rankings. The terminal also includes built-in help and a short, permission-gated local view. This is a source build guide, not a claim that a release or prebuilt downloads have been published.

## Documentation and license

Guides for each mode live in [docs/](docs/README.md). Wiretap is released under the [MIT License](LICENSE).