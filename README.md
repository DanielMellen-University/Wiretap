# Wiretap

Wiretap is a small C tool for understanding packet captures without having to learn a full network analyzer. It starts with local, offline files.

## Build

Use a C11 compiler and CMake 3.20 or newer:

~~~sh
cmake -S . -B build
cmake --build build --config Release
~~~

Run `wiretap --help` from the build output (`build/wiretap` with a typical Linux generator, or `build/Release/wiretap.exe` with Visual Studio).
