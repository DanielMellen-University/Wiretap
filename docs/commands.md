# Command reference

| Command | What it does |
| --- | --- |
| `wiretap <file.pcap>` | Preview up to 25 packets from a saved classic PCAP file. |
| `wiretap --limit N <file.pcap>` | Preview up to N packets. The whole file is still checked for corruption. |
| `wiretap --summary <file.pcap>` | Print packet and byte totals by protocol, with no addresses. |
| `wiretap --view-recorded <file.pcap>` | Show saved packets with plain-English summaries. |
| `wiretap --detail N [--field F] <file.pcap>` | Explain the layers and fields of packet N and show its raw bytes. |
| `wiretap --detail-view [--packet N] [--field F] <file.pcap>` | Browse packet details in the terminal and move the highlighted field. |
| `wiretap --follow <file.pcap>` | Pick a packet in the terminal and follow its conversation. |
| `wiretap --follow-record N <file.pcap>` | Follow the conversation containing packet N, without a terminal. |
| `wiretap --bandwidth [--packets] [--local <IP>] <file.pcap>` | Rank hosts and conversations in a saved capture. |
| `wiretap` | Open the local interface picker. Selecting an interface does not start capture. |
| `wiretap --list-interfaces` | Print the numbered interface list as text. |
| `wiretap --interface <name or number>` | Jump to the consent prompt for one local interface. |
| `wiretap --pick-interface` | Preview the picker only. This never captures. |
| `wiretap --capture-summary <interface> --authorized` | Print aggregate counts from a short, explicitly authorized local capture. |
| `wiretap open [--summary \| --limit N] <file.pcap>` | Open a saved classic PCAP file with the same preview, summary, and limit options as `wiretap <file.pcap>`. |
| `wiretap record <interface> --authorized --save <file.pcap>` | Run a short, explicitly authorized local capture and save the session as a classic PCAP file. The destination must not exist yet. |
| `wiretap --help` / `wiretap --version` | Print usage with the plain-English guide, or the version. |
| `wiretap --intro` | Print the beginner guide. Shown only on request; nothing is saved. |

Saved-file modes never open a network interface. Local modes ask for confirmation first and stop after three seconds or 128 reads.

In every interactive view, `?` opens the help screen (views, keys, and
a short glossary: IP address, port, protocol, packet, PCAP file,
interface) and the bottom key bar lists the keys that work there. The
key bar sits at the bottom and is fitted to the terminal width. While
help is open it is modal: save, selection, and other view keys do not
act until you press `?` or Esc to return (Q still quits).
