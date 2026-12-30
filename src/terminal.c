#define _POSIX_C_SOURCE 200809L
#include "terminal.h"

#include <stdio.h>

/* n/N carries a character for the detail view; a non-text quit
   must not inherit that character or a partial escape sequence. */
static TerminalKey quit_without_character(TerminalKeys *keys)
{
    keys->escape = 0;
    keys->character = 0;
    return KEY_QUIT;
}

TerminalKey terminal_feed(TerminalKeys *keys, unsigned char byte)
{
    unsigned previous = keys->escape;
    keys->escape = 0;
    if (byte == 3u || byte == 4u) {
        return quit_without_character(keys);
    }
    if (byte == 27u) {
        keys->escape = 1;
        return KEY_NONE;
    }
    if (previous == 1 && (byte == '[' || byte == 'O')) {
        keys->escape = 2;
        return KEY_NONE;
    }
    if (previous == 1) {
        return KEY_ESCAPE;
    }
    if (previous == 2) {
        if (byte >= 0x20u && byte < 0x40u) {
            keys->escape = 3;
            return KEY_NONE;
        }
        if (byte == 'A') {
            return KEY_UP;
        }
        if (byte == 'B') {
            return KEY_DOWN;
        }
        return KEY_NONE;
    }
    if (previous == 3) {
        if (byte >= 0x20u && byte < 0x40u) {
            keys->escape = 3;
        }
        return KEY_NONE; /* Ignore modified or unknown escape sequences. */
    }
    if (keys->editing) {
        if (byte == 8u || byte == 127u) {
            return KEY_BACKSPACE;
        }
        if (byte >= 32u && byte <= 126u) {
            keys->character = byte;
            return KEY_TEXT;
        }
    }
    switch (byte) {
    case '\n':
    case '\r': return KEY_ENTER;
    case ' ': return KEY_SPACE;
    case '/': return KEY_FILTER;
    case 'b':
    case 'B': return KEY_BANDWIDTH;
    case 's':
    case 'S': return KEY_SORT_ORDER;
    case 'w':
    case 'W': return KEY_SAVE;
    case '?': return KEY_HELP;
    case 'y':
    case 'Y': return KEY_YES;
    case 'p':
    case 'P':
        keys->character = byte;
        return KEY_TEXT;
    case 'n':
    case 'N':
    case 'q':
    case 'Q':
        /* Keep the character so the detail view can tell n (next
           packet) from q (quit); other views still see KEY_QUIT. */
        keys->character = byte;
        return KEY_QUIT;
    default: return KEY_NONE;
    }
}

TerminalKey terminal_expire_escape(TerminalKeys *keys)
{
    unsigned previous = keys->escape;
    keys->escape = 0;
    return previous == 1 ? KEY_ESCAPE : KEY_NONE;
}

#if !defined(_WIN32)
#include <errno.h>
#include <poll.h>
#include <time.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>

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
    mode.c_iflag &= (tcflag_t)~(IXON | IXOFF);
    mode.c_cc[VMIN] = 0;
    mode.c_cc[VTIME] = 0;
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &mode) != 0) {
        return false;
    }
    terminal->active = true;
    return true;
}

bool terminal_flush(Terminal *terminal)
{
    terminal->keys.escape = 0;
    return tcflush(STDIN_FILENO, TCIFLUSH) == 0;
}

void terminal_stop(Terminal *terminal)
{
    terminal_screen_stop(terminal);
    if (terminal->active) {
        int result;
        do {
            result = tcsetattr(STDIN_FILENO, TCSAFLUSH, &terminal->saved_mode);
        } while (result != 0 && errno == EINTR);
        terminal->active = false;
    }
}

static bool start_output(Terminal *terminal)
{
    const char *name = getenv("TERM");
    (void)terminal;
    return name == NULL || strcmp(name, "dumb") != 0;
}

static void stop_output(Terminal *terminal)
{
    (void)terminal;
}

void terminal_screen_size(unsigned *rows, unsigned *columns)
{
    struct winsize size = {0};
    bool known = ioctl(STDOUT_FILENO, TIOCGWINSZ, &size) == 0;
    *rows = known && size.ws_row != 0 ? (unsigned)size.ws_row : 24u;
    *columns = known && size.ws_col != 0 ? (unsigned)size.ws_col : 80u;
}

unsigned terminal_columns(void)
{
    struct winsize size = {0};
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &size) != 0 || size.ws_col == 0) {
        return 0;
    }
    return (unsigned)size.ws_col;
}

uint64_t terminal_now_ms(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        return 0;
    }
    return (uint64_t)now.tv_sec * 1000u + (uint64_t)now.tv_nsec / 1000000u;
}

TerminalKey terminal_poll(Terminal *terminal, unsigned milliseconds)
{
    struct pollfd input = {STDIN_FILENO, POLLIN, 0};
    for (unsigned i = 0; i < 8; ++i) {
        unsigned delay = i == 0 ? milliseconds : 0;
        int result;
        unsigned char byte;
        TerminalKey key;
        if (terminal->keys.escape != 0) {
            uint64_t elapsed = terminal_now_ms() - terminal->escape_started_ms;
            unsigned remaining = elapsed < 25u ? 25u - (unsigned)elapsed : 0;
            delay = delay < remaining ? delay : remaining;
        }
        result = poll(&input, 1, (int)delay);
        if (result == 0 || (result < 0 && errno == EINTR)) {
            if (terminal->keys.escape != 0 &&
                (terminal->escape_started_ms == 0 ||
                 terminal_now_ms() - terminal->escape_started_ms >= 25u)) {
                return terminal_expire_escape(&terminal->keys);
            }
            return KEY_NONE;
        }
        if (result < 0 || (input.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
            return quit_without_character(&terminal->keys);
        }
        if (read(STDIN_FILENO, &byte, 1) != 1) {
            return quit_without_character(&terminal->keys);
        }
        if (byte == 27u) {
            terminal->escape_started_ms = terminal_now_ms();
        }
        key = terminal_feed(&terminal->keys, byte);
        if (key != KEY_NONE) {
            return key;
        }
    }
    return KEY_NONE;
}
#else
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

bool terminal_available(void)
{
    DWORD mode;
    return GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mode) != 0 &&
        GetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), &mode) != 0;
}

bool terminal_start(Terminal *terminal)
{
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode;
    if (!terminal_available() || GetConsoleMode(input, &mode) == 0 ||
        SetConsoleMode(input, mode & ~(DWORD)(ENABLE_PROCESSED_INPUT |
            ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT)) == 0) {
        return false;
    }
    terminal->saved_mode = (uint32_t)mode;
    terminal->active = true;
    return true;
}

bool terminal_flush(Terminal *terminal)
{
    terminal->keys.escape = 0;
    return FlushConsoleInputBuffer(GetStdHandle(STD_INPUT_HANDLE)) != 0;
}

void terminal_stop(Terminal *terminal)
{
    terminal_screen_stop(terminal);
    if (terminal->active) {
        (void)SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), (DWORD)terminal->saved_mode);
        terminal->active = false;
    }
}

static bool start_output(Terminal *terminal)
{
    HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode;
    if (GetConsoleMode(output, &mode) == 0 ||
        SetConsoleMode(output, mode | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING) == 0) {
        return false;
    }
    terminal->saved_output_mode = (uint32_t)mode;
    return true;
}

static void stop_output(Terminal *terminal)
{
    (void)SetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), (DWORD)terminal->saved_output_mode);
}

void terminal_screen_size(unsigned *rows, unsigned *columns)
{
    CONSOLE_SCREEN_BUFFER_INFO size;
    if (GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &size) != 0) {
        *rows = (unsigned)(size.srWindow.Bottom - size.srWindow.Top + 1);
        *columns = (unsigned)(size.srWindow.Right - size.srWindow.Left + 1);
    } else {
        *rows = 24;
        *columns = 80;
    }
}

unsigned terminal_columns(void)
{
    CONSOLE_SCREEN_BUFFER_INFO size;
    if (GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &size) == 0) {
        return 0;
    }
    return (unsigned)(size.srWindow.Right - size.srWindow.Left + 1);
}

uint64_t terminal_now_ms(void)
{
    return (uint64_t)GetTickCount64();
}

TerminalKey terminal_poll(Terminal *terminal, unsigned milliseconds)
{
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    for (unsigned i = 0; i < 16; ++i) {
        INPUT_RECORD event;
        DWORD count = 0;
        DWORD wait = WaitForSingleObject(input, i == 0 ? (DWORD)milliseconds : 0);
        if (wait == WAIT_TIMEOUT) {
            return KEY_NONE;
        }
        if (wait != WAIT_OBJECT_0 ||
            ReadConsoleInputW(input, &event, 1, &count) == 0 || count != 1) {
            return quit_without_character(&terminal->keys);
        }
        if (event.EventType == KEY_EVENT && event.Event.KeyEvent.bKeyDown) {
            const KEY_EVENT_RECORD *key = &event.Event.KeyEvent;
            const DWORD modifiers = key->dwControlKeyState;
            const WCHAR character = key->uChar.UnicodeChar;
            if (key->wVirtualKeyCode == VK_ESCAPE) {
                return KEY_ESCAPE;
            }
            if (key->wVirtualKeyCode == VK_UP) {
                return KEY_UP;
            }
            if (key->wVirtualKeyCode == VK_DOWN) {
                return KEY_DOWN;
            }
            if ((key->wVirtualKeyCode == 'C' || key->wVirtualKeyCode == 'D') &&
                (modifiers & (LEFT_CTRL_PRESSED | RIGHT_CTRL_PRESSED)) != 0 &&
                (modifiers & (LEFT_ALT_PRESSED | RIGHT_ALT_PRESSED)) == 0) {
                /* A console may report the virtual key without a control byte. */
                return quit_without_character(&terminal->keys);
            }
            if (character > 0 && character < 128 &&
                (modifiers & (LEFT_ALT_PRESSED | RIGHT_ALT_PRESSED)) == 0) {
                TerminalKey decoded = terminal_feed(&terminal->keys, (unsigned char)character);
                if (decoded != KEY_NONE) {
                    return decoded;
                }
            }
        }
    }
    return KEY_NONE;
}
#endif

bool terminal_screen_start(Terminal *terminal)
{
    if (!terminal->active || terminal->screen_active || !start_output(terminal)) {
        return false;
    }
    terminal->screen_active = true;
    if (fputs("\x1b[?1049h", stdout) == EOF || fflush(stdout) != 0) {
        terminal_screen_stop(terminal);
        return false;
    }
    return true;
}

bool terminal_screen_clear(const Terminal *terminal)
{
    return terminal->screen_active && fputs("\x1b[H\x1b[2J", stdout) != EOF;
}

void terminal_screen_stop(Terminal *terminal)
{
    if (terminal->screen_active) {
        (void)fputs("\x1b[?1049l", stdout);
        (void)fflush(stdout);
        stop_output(terminal);
        terminal->screen_active = false;
    }
}
