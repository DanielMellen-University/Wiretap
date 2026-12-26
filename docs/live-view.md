# The local live view

Running `wiretap` with no arguments opens an interface picker. Picking a row does not start anything. Capture starts only after you press Y at a prompt that asks you to confirm you own the interface or have permission to observe it.

While it runs:

- Each row shows elapsed time, endpoints, protocol, length, and a header summary.
- `/` opens the filter bar, Enter applies it, and Esc clears it.
- Space pauses. Packets that arrive while paused are not kept.
- B shows bandwidth totals from the headers kept so far.
- Q or Ctrl+C exits.

Capture stops after three seconds or 128 reads, whichever comes first. For up to 15 seconds after that you can keep filtering the recent rows, but no new packets are read. At most 16 header summaries are kept in memory, nothing is saved or sent, and redirected input or output is refused for live mode.

On Linux, one interface with verified Ethernet-compatible framing can be selected, including loopback. On Windows, capture uses one local IPv4 address. If the operating system denies capture and you are authorized, run it with `sudo` on Linux or from an administrator terminal on Windows. Wiretap never elevates itself and never asks for promiscuous reception.
