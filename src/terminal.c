#include "terminal.h"

TerminalKey terminal_feed(TerminalKeys *keys, unsigned char byte)
{
    unsigned previous = keys->escape;
    keys->escape = 0;
    if (byte == 27u) {
        keys->escape = 1;
        return KEY_NONE;
    }
    if (previous == 1 && (byte == '[' || byte == 'O')) {
        keys->escape = 2;
        return KEY_NONE;
    }
    if (previous == 2) {
        if (byte == 'A') {
            return KEY_UP;
        }
        if (byte == 'B') {
            return KEY_DOWN;
        }
        return KEY_NONE;
    }
    switch (byte) {
    case '\n':
    case '\r': return KEY_ENTER;
    case ' ': return KEY_SPACE;
    case 'y':
    case 'Y': return KEY_YES;
    case 3:
    case 4:
    case 'n':
    case 'N':
    case 'q':
    case 'Q': return KEY_QUIT;
    default: return KEY_NONE;
    }
}

#if !defined(_WIN32)
#include <errno.h>
#include <poll.h>
#include <unistd.h>

bool terminal_available(void)
{
    return isatty(STDIN_FILENO) != 0 && isatty(STDOUT_FILENO) != 0;
}

bool terminal_start(Terminal *terminal)
{
    struct termios mode;
    if (!terminal_available() || tcgetattr(STDIN_FILENO, &terminal->saved_mode) != 0) {
        return false;
    }
    mode = terminal->saved_mode;
    /* Handle Ctrl-C explicitly so normal cancellation restores the input mode. */
    mode.c_lflag &= (tcflag_t)~(ICANON | ECHO | ISIG);
    mode.c_cc[VMIN] = 0;
    mode.c_cc[VTIME] = 0;
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &mode) != 0) {
        return false;
    }
    terminal->active = true;
    return true;
}

void terminal_stop(Terminal *terminal)
{
    if (terminal->active) {
        int result;
        do {
            result = tcsetattr(STDIN_FILENO, TCSAFLUSH, &terminal->saved_mode);
        } while (result != 0 && errno == EINTR);
        terminal->active = false;
    }
}

TerminalKey terminal_poll(Terminal *terminal, unsigned milliseconds)
{
    struct pollfd input = {STDIN_FILENO, POLLIN, 0};
    for (unsigned i = 0; i < 8; ++i) {
        int result = poll(&input, 1, i == 0 ? (int)milliseconds : 0);
        unsigned char byte;
        TerminalKey key;
        if (result == 0 || (result < 0 && errno == EINTR)) {
            return KEY_NONE;
        }
        if (result < 0 || (input.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
            return KEY_QUIT;
        }
        if (read(STDIN_FILENO, &byte, 1) != 1) {
            return KEY_QUIT;
        }
        key = terminal_feed(&terminal->keys, byte);
        if (key != KEY_NONE) {
            return key;
        }
    }
    return KEY_NONE;
}
#endif
