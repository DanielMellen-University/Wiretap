# Testing

Build with testing on (the default) and run the suite:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

Python 3 must be present at configure time. The suite covers header parsing, filters, the terminal layer, conversation grouping, bandwidth totals, and the command line, plus terminal-driven checks of the picker, filter, conversation, and bandwidth screens on Linux.

Every fixture is synthetic. Tests build their own captures and fake interface inventories, so the suite opens no sockets and needs no administrator access. CI runs the same commands on Ubuntu and Windows for every pull request and every push to `main`.
