# Packet detail

The packet detail view shows one saved packet as a list of layers. Each field has its value, the bytes it occupies, and a short plain-English explanation.

```sh
./build/wiretap --detail 1 demo.pcap
./build/wiretap --detail 1 --field 16 demo.pcap
./build/wiretap --detail-view demo.pcap
```

## Layers and fields

Packet numbers start at 1. The detail lists the layers Wiretap can decode: Ethernet, VLAN tags, ARP, IPv4, IPv6 and its extension headers, TCP, UDP, ICMP, ICMPv6, and DNS over UDP or TCP. Fields are numbered in order. Each line shows the field name, its value, and its byte range, for example `[bytes 26-29]`. The line under it explains what the field means.

## Raw bytes and highlighting

Below the layers, the raw captured bytes appear as hex with an ASCII column. Non-printable bytes show as dots in the ASCII column.

`--field N` selects field N. The selected field is marked with `>` in the layer list, and its bytes are wrapped in `[` and `]` in both the hex and ASCII columns.

## Truncated packets

When a capture saved fewer bytes than the packet had on the wire, the header line shows the captured length and the wire length, followed by a truncation note. A field that the cut runs through shows the bytes that were saved and is marked as cut, for example `(cut, 2 of 4)`. The hex dump ends with a line that marks where the capture cut the packet.

## Interactive view

`--detail-view` opens the same detail in the terminal. Use Up and Down (or k and j) to move the selected field, n or Space for the next packet, and p for the previous packet. Q or Esc leaves the view. `--packet N` and `--field N` choose where the view starts. The view fits the actual terminal width, including narrow terminals,
where field lines wrap and hex rows shorten; it does not assume 80
columns. When output is not a terminal, `--detail-view` prints one
plain snapshot instead.

The view reads saved capture files only. It loads at most 4,096 packets or 16 MiB of packet bytes and says so when it stops early.
