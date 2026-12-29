#ifndef WIRETAP_TERMINAL_H
#define WIRETAP_TERMINAL_H

#include <stdbool.h>
#include <stdint.h>

#if !defined(_WIN32)
#include <termios.h>
#endif

typedef enum {
    KEY_NONE, KEY_UP, KEY_DOWN, KEY_ENTER, KEY_SPACE, KEY_YES, KEY_QUIT, KEY_FILTER, KEY_ESCAPE, KEY_BACKSPACE, KEY_TEXT, KEY_BANDWIDTH, KEY_SORT_ORDER, KEY_SAVE, KEY_HELP
} TerminalKey;

typedef struct {
    unsigned escape;
    bool editing;
    unsigned char character;
} TerminalKeys;

typedef struct {
    TerminalKeys keys;
    bool active;
    bool screen_active;
#if defined(_WIN32)
    uint32_t saved_mode;
    uint32_t saved_output_mode;
#else
    struct termios saved_mode;
    uint64_t escape_started_ms;
#endif
} Terminal;

TerminalKey terminal_feed(TerminalKeys *keys, unsigned char byte);
TerminalKey terminal_expire_escape(TerminalKeys *keys);
bool terminal_available(void);
bool terminal_start(Terminal *terminal);
bool terminal_flush(Terminal *terminal);
void terminal_stop(Terminal *terminal);
bool terminal_screen_start(Terminal *terminal);
bool terminal_screen_clear(const Terminal *terminal);
void terminal_screen_stop(Terminal *terminal);
void terminal_screen_size(unsigned *rows, unsigned *columns);
/* Actual terminal width in columns, or 0 when it cannot be known.
   Unlike terminal_screen_size this never invents an 80-column default,
   so width-aware views can tell a real narrow terminal from a pipe. */
unsigned terminal_columns(void);
uint64_t terminal_now_ms(void);
TerminalKey terminal_poll(Terminal *terminal, unsigned milliseconds);

#endif
