#include "terminal.h"

#include <stdio.h>

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #condition); return 1; \
} } while (0)

int main(void)
{
    TerminalKeys keys = {0};
    CHECK(terminal_feed(&keys, 27) == KEY_NONE);
    CHECK(terminal_feed(&keys, '[') == KEY_NONE);
    CHECK(terminal_feed(&keys, 'A') == KEY_UP);
    CHECK(terminal_feed(&keys, 27) == KEY_NONE);
    CHECK(terminal_feed(&keys, 'O') == KEY_NONE);
    CHECK(terminal_feed(&keys, 'B') == KEY_DOWN);
    CHECK(terminal_feed(&keys, '\r') == KEY_ENTER);
    CHECK(terminal_feed(&keys, '\n') == KEY_ENTER);
    CHECK(terminal_feed(&keys, ' ') == KEY_SPACE);
    CHECK(terminal_feed(&keys, '/') == KEY_FILTER);
    CHECK(terminal_feed(&keys, 'y') == KEY_YES);
    CHECK(terminal_feed(&keys, 'n') == KEY_QUIT);
    CHECK(terminal_feed(&keys, 'q') == KEY_QUIT);
    CHECK(terminal_feed(&keys, 3) == KEY_QUIT);
    CHECK(terminal_feed(&keys, 'x') == KEY_NONE);
    CHECK(terminal_feed(&keys, 27) == KEY_NONE);
    CHECK(terminal_expire_escape(&keys) == KEY_ESCAPE);
    CHECK(terminal_expire_escape(&keys) == KEY_NONE);
    CHECK(terminal_feed(&keys, 27) == KEY_NONE);
    CHECK(terminal_feed(&keys, '[') == KEY_NONE);
    CHECK(terminal_feed(&keys, '1') == KEY_NONE);
    CHECK(terminal_feed(&keys, ';') == KEY_NONE);
    CHECK(terminal_feed(&keys, '2') == KEY_NONE);
    CHECK(terminal_feed(&keys, 'A') == KEY_NONE);
    CHECK(terminal_expire_escape(&keys) == KEY_NONE);
    CHECK(terminal_feed(&keys, 27) == KEY_NONE);
    CHECK(terminal_feed(&keys, 'x') == KEY_ESCAPE);
    return 0;
}
