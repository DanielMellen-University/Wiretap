# Architecture

Wiretap is one C11 executable with no third-party libraries. `CMakeLists.txt` lists every source file, and the build treats warnings as errors on both MSVC (`/W4 /WX`) and other compilers (`-Wall -Wextra -Wpedantic -Werror`).

## Layers

- Entry: `main.c` parses the command line and dispatches to a mode. `capture.c` is the classic PCAP reader used by every saved-file mode.
- Parsing: `packet.c` decodes Ethernet, VLAN, IPv4, IPv6, TCP, UDP, and ICMP headers into fixed-size metadata. It does not retain frame bytes after parsing.
- Meaning: `summary.c` and `app_summary.c` turn headers, plus a short allowlist of application fields in the saved view, into plain-English sentences. `app_tls.c` reads the site name from a complete TLS ClientHello.
- Grouping and totals: `conversation.c` groups packets into conversations, `conversation_file.c` scans saved files for them, and the `bandwidth*.c` files total bytes and packets per host and conversation.
- Local capture: `interfaces.c` lists interfaces, `linux_framing.c` verifies Linux framing, and `live_linux.c` / `live_windows.c` hold the platform capture code behind the shared `live.c` interface. `filter.c` and `filter_edit.c` implement the live filter.
- Terminal: `terminal.c`, `picker.c`, `view.c`, `live_rows.c`, and the `*_view.c` / `*_render.c` files draw screens and handle keys. They render metadata produced by the layers above and do not parse packets themselves.

## Design choices worth knowing

- Bounds everywhere: packet size, scan records, scan bytes, kept rows, and capture time all have fixed caps, so a hostile or broken file cannot make the tool allocate without limit.
- Metadata first: live rows are built from headers only. Application fields are read only in the saved view, from complete packets, against an allowlist.
- Synthetic tests: the test suite builds its own captures and terminal fixtures, so CI needs no capture privileges on either operating system.
