# Quick start

Start with a synthetic capture. It lets you try Wiretap without a real capture, a network connection, or administrator access after building the tool.

## Build

You need a C11 compiler and CMake 3.20 or newer. Python 3 is used for the sample and tests, not for running Wiretap.

~~~sh
cmake -S . -B build
cmake --build build --config Release
~~~

With a typical Linux generator the program is `build/wiretap`. With Visual Studio it is `build\Release\wiretap.exe`. Check the executable before continuing; the command `wiretap --version` should print `Wiretap 1.0.0`.

## Open your first sample

On Linux, run these from the repository directory:

~~~sh
python3 examples/make_demo.py demo.pcap
./build/wiretap open demo.pcap
./build/wiretap open --summary demo.pcap
~~~

With Visual Studio on Windows:

~~~powershell
py -3 examples\make_demo.py demo.pcap
.\build\Release\wiretap.exe open demo.pcap
.\build\Release\wiretap.exe open --summary demo.pcap
~~~

The generator writes a fake capture and never connects to the network. It refuses to replace an existing file; use a new name if `demo.pcap` already exists. The preview shows individual packets. The summary gives protocol totals without the individual addresses.

## Build without tests

To build only the program, without the test suite or its Python requirement:

~~~sh
cmake -S . -B build -DBUILD_TESTING=OFF
cmake --build build --config Release
~~~

## New to networking?

Run `wiretap --intro` for a one-screen guide and `wiretap --help` for all commands. In any interactive view, press `?` for help in plain English or `Q` to quit. The intro appears only when you ask and does not write to your home directory.

Next: [read a saved capture](saved-captures.md), [pick a packet to inspect](packet-detail.md), or [find a command](commands.md).
