# Bandwidth rankings

For a saved capture:

```sh
./build/wiretap --bandwidth --local 192.0.2.1 summaries.pcap
./build/wiretap --bandwidth --packets --local 192.0.2.1 summaries.pcap
```

`--local` names an address that belongs to the machine you want to count, and can be repeated. With a local address set, a packet counts when it joins one local and one remote unicast address. Without it, both endpoints receive the packet totals, so host rows add up to more than the distinct packet volume.

Numbers are totals in original record bytes, not rates. Conversation totals count each packet once and use the same grouping as the follow view. The saved view scans at most 4,096 records or 64 MiB.

An address may carry a name taken from a DNS answer observed in the same file. That label is a hint from the capture, not verified identity, and Wiretap makes no DNS lookups of its own.

During a local capture, press B for the same ranking from the headers already kept, and S to switch between bytes and packet count. The ranking does not extend the capture and ignores the row filter.
