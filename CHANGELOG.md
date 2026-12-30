# Changelog

## 1.0.0

- Read classic PCAP 2.4 with Ethernet or raw IP framing. Preview records, count protocols, or read plain-English summaries from a saved file.
- Follow TCP, UDP, or echo conversations and rank hosts and conversations by bytes or packet count.
- Inspect one saved packet's layers, field explanations, and highlighted bytes. The interactive view handles narrow terminals and exits cleanly on interrupted input.
- Use built-in beginner help, a glossary, and keys fitted to each terminal view. Help pauses the keys underneath it.
- Review a short, explicitly authorized local session. The live display shows headers; an explicit save can produce a new classic PCAP containing packet bytes.
- Build from C11 source on Linux or Windows. See [known limits](docs/privacy-and-limits.md).

For a first run, use the [synthetic sample](docs/quick-start.md).
