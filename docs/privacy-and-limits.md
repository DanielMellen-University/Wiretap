# Privacy and limits

Wiretap is built to show less than a full analyzer, on purpose.

## What it does not do

- It does not reassemble streams, verify checksums, or decrypt traffic.
- It does not display HTTP paths, query strings, headers, credentials, or bodies; DNS resource data; or TLS session values.
- It does not send data anywhere, make DNS lookups, transmit packets, or request promiscuous reception.
- It does not elevate itself. If capture needs permission, you grant it through your operating system.
- It does not read PCAPNG files, and it does not track TCP sessions. Conversation grouping is address and port matching for reading.

## What can still be sensitive

The default live display shows header summaries only. Live capture requires explicit consent, and Wiretap never saves it automatically. An explicit save writes a local classic PCAP containing recorded packet bytes, which can include payloads. Only record traffic you are authorized to capture, and keep saved files private.

Addresses, DNS names, and TLS site names can reveal a lot even without payloads. Review output before sharing it, and prefer `--summary` or the synthetic sample for screenshots and bug reports. Terminal recording software can see whatever the live view shows, just as it can see any other program.

## Hard limits

| Limit | Value |
| --- | --- |
| Single packet size | 16 MiB |
| Preview rows by default | 25 |
| Offline follow and bandwidth scan | 4,096 records or 64 MiB |
| Local capture | 3 seconds or 128 reads |
| Kept live rows | 16 header summaries |
| Diagnostic capture observations | 64 |
