# Troubleshooting

**The sample generator says the file exists.** It refuses to overwrite. Choose a new output name, or remove the old sample yourself.

**Wiretap rejects my capture file.** Check that it is classic PCAP 2.4, not PCAPNG, and that the link type is Ethernet or raw IP. Export again from your analyzer with those settings. A file cut off mid-record is reported with the packet number where it broke.

**The preview stops at 25 packets.** That is the default row limit. Use `--limit 100`, or `--summary` for totals. The rest of the file is still checked for corruption either way.

**Local capture is denied.** The operating system controls capture permission. If you are authorized, use `sudo ./build/wiretap` on Linux or an administrator Windows Terminal on Windows. Saved-file modes never need this.

**My interface is not selectable on Linux.** Only interfaces with verified Ethernet-compatible framing, including loopback, can be selected. IP-only tunnels and unverifiable framing are left out rather than guessed at.

**A conversation looks merged or split.** Grouping matches address and port pairs, so a reused pair merges and a changed port splits. That is expected; Wiretap does not track sessions.

**The bandwidth ranking is unavailable live.** Wiretap could not establish the local address scope for the interface, so it declines to rank instead of guessing which side is local.
