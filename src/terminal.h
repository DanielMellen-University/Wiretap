#ifndef WIRETAP_TERMINAL_H
#define WIRETAP_TERMINAL_H

#include <stdbool.h>

#if defined(_WIN32)
#include <stdint.h>
#else
#include <termios.h>
#endif

typedef enum {
    KEY_NONE, KEY_UP, KEY_DOWN, KEY_ENTER, KEY_SPACE, KEY_YES, KEY_QUIT, KEY_FILTER
} TerminalKey;

typedef struct {
    unsigned escape;
} TerminalKeys;

typedef struct {
    TerminalKeys keys;
    bool active;
#if defined(_WIN32)
    uint32_t saved_mode;
#else
    struct termios saved_mode;
#endif
} Terminal;

TerminalKey terminal_feed(TerminalKeys *keys, unsigned char byte);
bool terminal_available(void);
bool terminal_start(Terminal *terminal);
bool terminal_flush(Terminal *terminal);
void terminal_stop(Terminal *terminal);
TerminalKey terminal_poll(Terminal *terminal, unsigned milliseconds);

#endif
