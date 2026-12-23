# Wiretap

Wiretap is a small C tool for understanding packet captures without having to learn a full network analyzer. It can read saved files or show a short, explicitly authorized view of your own local traffic.

## Build

Use a C11 compiler and CMake 3.20 or newer:

~~~sh
cmake -S . -B build
cmake --build build --config Release
~~~

Run `wiretap --help` from the build output (`build/wiretap` with a typical Linux generator, or `build/Release/wiretap.exe` with Visual Studio).

## Try a sample

Python 3 generates a small fake capture. It does not connect to a network, need administrator access, or overwrite an existing file.

~~~sh
python3 examples/make_demo.py demo.pcap
./build/wiretap demo.pcap
./build/wiretap --summary demo.pcap
~~~

On Windows, use `py -3 examples/make_demo.py demo.pcap` and `.\build\Release\wiretap.exe demo.pcap` with Visual Studio. To run the test suite on either system, install Python 3 at configure time and run `ctest --test-dir build -C Release --output-on-failure`.

The preview shows up to 25 packet rows by default. Use `--limit 100` to show more or `--summary` for aggregate protocol counts without addresses. Both still read the entire file and report corruption even past the last displayed packet.

### What to expect

- **Classic PCAP 2.4:** both byte orders and both timestamp precisions. PCAPNG is not supported. If exporting from another analyzer, select classic PCAP with Ethernet or raw IP framing.
- **Metadata only:** capture time, lengths, Ethernet/VLAN, IPv4/IPv6 addresses, TCP/UDP ports and ICMP echo labels. Unknown link types and protocols remain counted without guessed labels. Wiretap does not reassemble fragments, verify checksums, decode application payloads or start local capture unless you select it explicitly.
- **Captured vs. original:** the first byte count is what's saved in the file. It can be below the original packet size if the capture only kept part of each packet. A file ending inside a record is instead an error, reported by packet number.
- **Memory and privacy:** packets above 16 MiB are rejected; one reusable packet buffer is used. Packet contents never leave your computer. A preview can show real network addresses, so share the summary or synthetic demo when appropriate.

Configure with `-DBUILD_TESTING=OFF` to build just the app without Python.

## Pick an interface and watch local packets

Run `./build/wiretap` in a Linux terminal (`.\build\Release\wiretap.exe` in a Windows terminal). A network interface is the connection your computer uses, such as Wi-Fi, Ethernet, or Loopback (this computer talking to itself).

1. Use Up/Down to pick a row and Enter to select it. This does not start capture.
2. Press Y only if you own the local interface or have permission to observe it. Q cancels.
3. Each new row shows elapsed time, sender, receiver, protocol, original packet length, and a short header summary. Space pauses the visible view; Space again resumes. Packets during a pause are skipped, not queued for display. Q or Ctrl+C stops.

Use `wiretap --list-interfaces` for a numbered text list or `wiretap --interface 2` to jump to the consent prompt for row 2. Exact interface labels also work when unique; use numbers if a name matches multiple entries. `--interface 2 --authorized` explicitly confirms permission when launching in a terminal. `--pick-interface` is a preview-only picker that never captures.

Live rows are allowed only in an interactive terminal, never with redirected input or output. They show addresses and other header metadata, not application payloads. Wiretap does not save or send live rows; your terminal scrollback can still contain what you saw. Sessions stop after three seconds or 128 reads. Linux accepts one interface with verified Ethernet-compatible framing, including loopback. IP-only tunnels and interfaces whose framing cannot be verified are not selectable. Windows uses one local IPv4 address, so adapters without a usable IPv4 address are not selectable.

If capture is denied and you are authorized, use `sudo ./build/wiretap` on Linux, or open **Windows Terminal → Run as administrator** and run `.\build\Release\wiretap.exe` from the repo folder. Wiretap never elevates itself.

No permission or no compatible interface? Use the same packet columns on a file without touching a live interface:

~~~sh
python3 examples/make_demo.py demo.pcap
./build/wiretap --view-recorded demo.pcap
~~~

## Short local diagnostic

This mode is optional. Only monitor a local interface you own or are authorized to observe. Use `--capture-summary <local-interface> --authorized`. Choose a single interface name on Linux, or a specific local IPv4 address on Windows. For the interactive picker and packet rows, run Wiretap with no arguments instead.

The [Linux packet socket](https://man7.org/linux/man-pages/man7/packet.7.html) and [Windows IP-level receive mode](https://learn.microsoft.com/en-us/windows/win32/winsock/sio-rcvall) require OS permission. Wiretap does not elevate itself, transmit packets, or request promiscuous reception. It stops after three seconds or 128 reads, retains at most 64 metadata observations, and prints aggregate counts only. It does not save frames or retain payloads. Linux keeps ordinary inbound-to-host and outbound observations; Windows keeps IPv4 packets whose source or destination is the selected local address. If permission is unavailable, the sample file and offline preview do not need it.

CI exercises capture reading and retained metadata using synthetic saved packets. The Linux fixture also checks that unknown and mismatched frame types never reach the row renderer. CI does not open a live socket.
