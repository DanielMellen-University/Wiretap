# Following a conversation

`wiretap --follow <file.pcap>` lists the TCP, UDP, and echo packets in a saved capture that can be grouped, then shows one conversation in timestamp order with the two endpoints labeled A and B.

Grouping rules:

- TCP and UDP match on IP address and port, in either direction.
- Echo pings match on address and identifier.
- Different protocols, address families, and VLANs stay in separate groups.
- A reused address and port pair counts as one group. This is grouping for reading, not TCP session tracking, and packets are not reassembled.

Pressing Space shows limited text for the current conversation: redacted HTTP request and status lines plus a small set of FTP and SMTP control tokens. Targets, headers, arguments, and bodies stay hidden.

Without a terminal, `wiretap --follow-record 3 <file.pcap>` follows packet 3 with metadata only. Packet numbers count every record in the file, including packets the selector would skip. Offline follow scans at most the first 4,096 records or 64 MiB, and says so when it hits that limit.
