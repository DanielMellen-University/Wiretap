# Wiretap backlog

Keep one independently testable feature per PR. Start from saved captures so users can learn the tool without administrator privileges or live traffic.

## First milestone: offline preview

- [ ] Open classic PCAP files on Linux and Windows. Print timestamps, captured lengths and readable packet metadata for Ethernet, IPv4, IPv6 and common transports.
- [ ] Handle both byte orders, both timestamp precisions and incomplete input explicitly. Use generated synthetic fixtures for all tests.

## Follow-ups

1. Filter displayed records by protocol, IP or port, with errors that explain how to fix the filter.
2. Add a conversation view, expandable packet layers and an opt-in raw-byte view. Keep raw bytes out of the default summary.
3. Add offline DNS, HTTP, ping and TLS server-name summaries where the relevant metadata is present. Do not promise visibility into encrypted content.
4. Rank endpoints by bytes using explicit capture and time boundaries.
5. Add PCAPNG import and Wireshark-readable export. Make export explicit and document capture-file sensitivity.
6. Prototype a beginner-friendly TUI against the offline reader: open, preview, filter, inspect and quit.
7. Review platform capabilities and permissions for local diagnostic capture; then add explicit interface selection and authorized capture as a separate feature. Keep it opt-in and off by default. Do not ship elevated install settings.

Live capture, payload decoding, export and the TUI are not part of the first milestone.
