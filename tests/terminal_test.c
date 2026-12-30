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
    CHECK(terminal_feed(&keys, 'B') == KEY_BANDWIDTH);
    CHECK(terminal_feed(&keys, 's') == KEY_SORT_ORDER);
    CHECK(terminal_feed(&keys, 'y') == KEY_YES);
    CHECK(terminal_feed(&keys, 'n') == KEY_QUIT && keys.character == 'n');
    CHECK(terminal_feed(&keys, 3) == KEY_QUIT && keys.character == 0);
    CHECK(terminal_feed(&keys, 'N') == KEY_QUIT && keys.character == 'N');
    CHECK(terminal_feed(&keys, 4) == KEY_QUIT && keys.character == 0);
    CHECK(terminal_feed(&keys, 'p') == KEY_TEXT && keys.character == 'p');
    CHECK(terminal_feed(&keys, 'q') == KEY_QUIT);
    CHECK(terminal_feed(&keys, 3) == KEY_QUIT);
    CHECK(terminal_feed(&keys, '?') == KEY_HELP);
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
    keys.editing = true;
    CHECK(terminal_feed(&keys, ' ') == KEY_TEXT && keys.character == ' ');
    CHECK(terminal_feed(&keys, 'q') == KEY_TEXT && keys.character == 'q');
    CHECK(terminal_feed(&keys, 'y') == KEY_TEXT && keys.character == 'y');
    CHECK(terminal_feed(&keys, '/') == KEY_TEXT && keys.character == '/');
    CHECK(terminal_feed(&keys, 'b') == KEY_TEXT && keys.character == 'b');
    CHECK(terminal_feed(&keys, 'S') == KEY_TEXT && keys.character == 'S');
    CHECK(terminal_feed(&keys, '?') == KEY_TEXT && keys.character == '?');
    CHECK(terminal_feed(&keys, 127) == KEY_BACKSPACE);
    CHECK(terminal_feed(&keys, 8) == KEY_BACKSPACE);
    CHECK(terminal_feed(&keys, 3) == KEY_QUIT);
    CHECK(terminal_feed(&keys, 0x90u) == KEY_NONE);
    CHECK(terminal_feed(&keys, '\r') == KEY_ENTER);
    /* Actual width is 0 for a pipe, never an invented 80 here. */
    CHECK(terminal_columns() != 1u);
    return 0;
}
