# Reading saved captures

Wiretap reads classic PCAP 2.4 files. Both byte orders and both timestamp precisions (microseconds and nanoseconds) work, with Ethernet or raw IP link types. PCAPNG is not supported, so export as classic PCAP from another analyzer first.

A few details that matter when a file looks odd:

- Each row shows captured bytes next to the original packet size. Captured can be smaller when the recording tool kept only part of each packet.
- A file that ends in the middle of a record is an error, reported with the packet number, even if that packet is past the display limit.
- Packets above 16 MiB are rejected. One reusable buffer holds the packet being read, so memory use does not grow with file size.
- The preview shows 25 rows by default. `--limit` raises that, and `--summary` skips rows entirely and prints protocol totals without addresses.

Only open captures you are authorized to inspect. A preview can contain real addresses, so share the summary or a synthetic sample instead of a raw preview when other people will see it.
