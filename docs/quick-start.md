# Quick start

You need a C11 compiler, CMake 3.20 or newer, and Python 3 for the sample generator and the tests. Python is not needed to run Wiretap itself.

```sh
cmake -S . -B build
cmake --build build --config Release
python3 examples/make_demo.py demo.pcap
./build/wiretap demo.pcap
./build/wiretap --summary demo.pcap
```

On Windows with Visual Studio, the executable is `build\Release\wiretap.exe` and the sample command is `py -3 examples\make_demo.py demo.pcap`.

The sample generator writes a small fake capture and refuses to overwrite an existing file. It does not connect to a network. If `demo.pcap` already exists from an earlier run, pick a new name or remove the old file yourself.

To build only the program, without the test suite or its Python requirement:

```sh
cmake -S . -B build -DBUILD_TESTING=OFF
cmake --build build --config Release
```

Run `./build/wiretap --help` for the full list of modes.

## New to networking?

Run `./build/wiretap --intro` for a one-screen guide. It is shown only
when you ask: Wiretap keeps no first-run marker and writes nothing to
your home folder. Inside any view, press `?` for help in plain English
and `Q` to quit. Opening a saved `.pcap` file needs no administrator
access; only live capture may ask for it, and Wiretap never elevates
itself.
