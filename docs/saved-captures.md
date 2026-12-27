# Reading saved captures

Wiretap reads classic PCAP 2.4 files. Both byte orders and both timestamp precisions (microseconds and nanoseconds) work, with Ethernet or raw IP link types. PCAPNG is not supported, so export as classic PCAP from another analyzer first.

A few details that matter when a file looks odd:

- Each row shows captured bytes next to the original packet size. Captured can be smaller when the recording tool kept only part of each packet.
- A file that ends in the middle of a record is an error, reported with the packet number, even if that packet is past the display limit.
- Packets above 16 MiB are rejected. One reusable buffer holds the packet being read, so memory use does not grow with file size.
- The preview shows 25 rows by default. `--limit` raises that, and `--summary` skips rows entirely and prints protocol totals without addresses.

Only open captures you are authorized to inspect. A preview can contain real addresses, so share the summary or a synthetic sample instead of a raw preview when other people will see it.

## Saving captures

Wiretap writes classic PCAP 2.4 in little-endian byte order with microsecond timestamps: a 24-byte global header (magic `0xa1b2c3d4`, snaplen 65535 unless a frame is larger) and a 16-byte header before each packet with the timestamp, captured length, and original length. Files in this format open in Wireshark and `tshark`.

- In the live view, press **W**, then quit. Wiretap asks for a new file name and saves the packets captured in that session.
- `wiretap record <interface> --authorized --save <file.pcap>` captures for the same short window without the live screen and saves the session.
- An existing destination is never replaced. Pick a new name.
- `wiretap open <file.pcap>` opens a saved file again and shows the same preview as `wiretap <file.pcap>`. Saved files also work with `--view-recorded`, `--follow`, and `--bandwidth`.

On Linux, saved sessions use Ethernet framing (link type 1). On Windows, the raw IPv4 socket gives IP packets (link type 228). PCAPNG files are not read; export them as classic PCAP first.

A saved session contains full packet bytes, including addresses and payloads. Keep saved files private and only capture traffic you are authorized to record.
