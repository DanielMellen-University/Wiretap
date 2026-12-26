# Live view filters

Press `/` in the local view and type one or more conditions. Spaces mean all conditions must match.

| Filter | Matches |
| --- | --- |
| `tcp`, `udp`, `icmp`, `icmpv6` | That transport protocol. |
| `ipv4`, `ipv6` | That address family. |
| `dns` | TCP or UDP on port 53, from header metadata only. |
| `192.168.1.5` or `2001:db8::1` | Either endpoint has that address. |
| `port 443` | Either endpoint uses that port. |
| `tcp port 443` | Both conditions together. |

Applying a filter re-checks the rows already kept and applies to new arrivals. An invalid filter keeps the previous one and shows an example instead of clearing your view. Esc clears the filter and restores the kept rows.
