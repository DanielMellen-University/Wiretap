# Questions

**Is this a Wireshark replacement?** No. Wireshark decodes far more protocols in far more depth. Wiretap covers the common cases in plain English and stops there.

**Can it read a capture I made in Wireshark?** Yes, if you export it as classic PCAP with Ethernet or raw IP framing. PCAPNG files are not read.

**Does it need administrator access?** Not for saved files, which are the main path. Local capture follows your operating system's permission rules, and Wiretap never elevates itself.

**Does anything leave my computer?** No. There is no network client in the tool, no telemetry, and live rows are kept in memory only for the short review window.

**Why does capture stop after three seconds?** The live view is a quick look at your own traffic, not a recorder. Short, bounded capture keeps the tool simple and limits how much metadata sits in memory.

**Which systems does it run on?** Linux and Windows, built from the same C11 sources and tested in CI on both.

**I know nothing about networking. Where do I start?** Run
`wiretap --intro`, then open the synthetic sample capture. Press `?`
in any view for plain-English help and a glossary. The intro is shown
only when you ask for it; Wiretap stores no first-run marker.

**The help text looks plain. Is that a bug?** No. Help, key bars, and
the intro are plain ASCII on purpose, so they render the same in
Windows Terminal, small terminals, and redirected logs.
