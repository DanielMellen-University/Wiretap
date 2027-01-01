# Changelog

## 1.0.0

- Read classic PCAP 2.4 with Ethernet or raw IP framing, either byte order, and microsecond or nanosecond timestamps. For PCAPNG, export to [a supported classic PCAP format](docs/saved-captures.md) first.
- Preview 25 records by default. `--limit` changes how many rows appear, not what is checked: a file that ends mid-record still reports the failing packet number.
- Follow TCP, UDP, or echo conversations and rank hosts and conversations by bytes or packet count.
- Inspect one saved packet's layers, field explanations, and highlighted bytes. The detail view wraps fields and shortens hex rows on narrow screens. After stepping to another record, Ctrl-C, Ctrl-D, or closed input exits without leaving the terminal in the alternate screen. Linux synthetic terminal tests cover widths from 20 to 25 columns.
- Detail distinguishes the bytes kept from the original packet length and marks fields cut short. The interactive detail browser stops after 4,096 packets or 16 MiB and notes when it loads only part of the capture.
- Use built-in beginner help, a glossary, and keys fitted to each terminal view. Help pauses the keys underneath it.
- The local view can [filter displayed headers](docs/filters.md) by protocol, address family, address, or port. Conditions combine with AND; an invalid edit leaves the previous filter in place.
- Review a short, explicitly authorized local session. The live display shows headers; an explicit save can produce a new classic PCAP containing packet bytes.
- Build from C11 source on Linux or Windows. See [saved-file and export limits](docs/saved-captures.md).

For a first run, use the [synthetic sample](docs/quick-start.md).
