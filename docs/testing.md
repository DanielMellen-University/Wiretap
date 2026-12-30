# Testing

Build with testing on (the default) and run the suite:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

Python 3 must be present at configure time. The suite covers header parsing, filters, the terminal layer, conversation grouping, bandwidth totals, and the command line, plus terminal-driven checks of the picker, filter, conversation, and
bandwidth screens on Linux. Synthetic-terminal checks also cover the
`?` help overlay: modal blocking of hidden save and view keys, the
fitted bottom key bar, and narrow terminal widths.

Every fixture is synthetic. Tests build their own captures and fake interface inventories, so the suite opens no sockets and needs no administrator access. CI runs the same commands on Ubuntu and Windows for every pull request and every push to `main`.

## Narrow saved-packet detail regression (WT-012)

`wiretap-detail-terminal-ui` uses the real Linux CLI with synthetic saved captures
and independent pseudo-terminals for input and output. It checks Ctrl-C, Ctrl-D
and input hangup after `n` or `N`, including with help displayed. A clean exit
must leave the alternate screen and, when the input device still exists, restore
its terminal mode. The test checks every width from 20 through 25 columns for
both detail and help frames, resizes an open view, and checks the empty and
capture-limit notices. The terminal and packet detail C tests cover input loss,
printable width, large offsets, and ANSI-marked byte selections. Windows CI runs
the C tests and redirected CLI snapshots, not the Linux pseudo-terminal suite.

The redirected detail snapshot `tests/packet_detail_snapshots/view_tcp_field2.txt`
is byte-for-byte unchanged from current `main`. WT-011's merged PR #15 had 17
intermediate trees (inclusive `a5c69e75` through `486b5464`) with the old snapshot's
key bar on the second line after the view had moved the bar to the bottom.
`ae841ad4` corrected that snapshot before the normal merge `fb4188df`.
The intermediate mismatch is historical; no published history was rewritten.
