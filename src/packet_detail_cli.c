#define _POSIX_C_SOURCE 200809L
#include "packet_detail_cli.h"
#include "packet_detail_file.h"
#include "packet_detail_render.h"
#include "terminal.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <sys/stat.h>
#include <unistd.h>
#endif

typedef struct {
    const char *path;
    uint32_t selected;
    uint32_t field;
    bool show_bytes;
} DetailOptions;

static bool parse_number(const char *text, uint32_t *result)
{
    uint32_t value = 0;
    for (; *text != '\0'; ++text) {
        uint32_t digit;
        if (*text < '0' || *text > '9') {
            return false;
        }
        digit = (uint32_t)(*text - '0');
        if (value > (UINT32_MAX - digit) / 10u) {
            return false;
        }
        value = value * 10u + digit;
    }
    *result = value;
    return value != 0;
}

static bool parse_options(DetailOptions *options, int argc, char *argv[])
{
    bool flags = true;
    if (argc < 2 || !parse_number(argv[0], &options->selected) ||
        options->selected > PACKET_DETAIL_RECORD_LIMIT) {
        return false;
    }
    for (int index = 1; index < argc; ++index) {
        const char *argument = argv[index];
        if (flags && strcmp(argument, "--") == 0) {
            flags = false;
        } else if (flags && strcmp(argument, "--field") == 0 && options->field == 0) {
            if (++index == argc || !parse_number(argv[index], &options->field) ||
                options->field > PACKET_DETAIL_MAX_FIELDS) {
                return false;
            }
        } else if (flags && strcmp(argument, "--show-bytes") == 0 && !options->show_bytes) {
            options->show_bytes = true;
        } else if (options->path == NULL && (!flags || argument[0] != '-')) {
            options->path = argument;
        } else {
            return false;
        }
    }
    return options->path != NULL && options->path[0] != '\0';
}

static bool raw_terminal_endpoints_match(void)
{
#if defined(_WIN32)
    /* The separate Windows console and VT-mode checks are still mandatory. */
    return true;
#else
    struct stat input;
    struct stat output;
    if (fstat(STDIN_FILENO, &input) != 0 || fstat(STDOUT_FILENO, &output) != 0 ||
        !S_ISCHR(input.st_mode) || !S_ISCHR(output.st_mode) ||
        input.st_dev != output.st_dev || input.st_ino != output.st_ino ||
        input.st_rdev != output.st_rdev) {
        return false;
    }
#if defined(__linux__)
    /* Do not let a forced TERM label make a direct Linux console eligible. */
    const char *device = ttyname(STDOUT_FILENO);
    if (device == NULL || strncmp(device, "/dev/pts/", 9) != 0) {
        return false;
    }
#endif
    return true;
#endif
}

/* TERM labels outside this narrow list are not a promise of alternate-screen behavior. */
static bool raw_screen_type_known(void)
{
#if defined(_WIN32)
    /* terminal_screen_start still requires successful Windows VT-mode activation. */
    return true;
#else
    const char *term = getenv("TERM");
    return term != NULL &&
        (strcmp(term, "xterm") == 0 || strcmp(term, "xterm-256color") == 0);
#endif
}

static bool confirm_raw_bytes(Terminal *terminal, uint32_t selected)
{
    uint64_t started;
    if (!terminal_flush(terminal)) {
        return false;
    }
    (void)printf("Saved packet %" PRIu32 ": raw bytes can contain private data.\n", selected);
    (void)fputs("Press Y to show a short raw byte prefix in this terminal, or Q to leave it hidden.\n", stdout);
    if (fflush(stdout) != 0) {
        return false;
    }
    started = terminal_now_ms();
    for (unsigned i = 0; i < 150u && terminal_now_ms() - started < 15000u; ++i) {
        TerminalKey key = terminal_poll(terminal, 100);
        if (key == KEY_YES) {
            return true;
        }
        if (key == KEY_QUIT || key == KEY_ESCAPE) {
            return false;
        }
    }
    return false;
}

static void wait_for_close(Terminal *terminal)
{
    uint64_t started = terminal_now_ms();
    for (unsigned i = 0; i < 300u && terminal_now_ms() - started < 30000u; ++i) {
        TerminalKey key = terminal_poll(terminal, 100);
        if (key == KEY_QUIT || key == KEY_ESCAPE || key == KEY_ENTER) {
            break;
        }
    }
}

static size_t byte_screen_limit(void)
{
    unsigned rows;
    unsigned columns;
    terminal_screen_size(&rows, &columns);
    if (rows < 8u || columns < 70u) {
        return 0;
    }
    if (rows - 7u > PACKET_DETAIL_HEX_LIMIT / 12u) {
        return PACKET_DETAIL_HEX_LIMIT;
    }
    return (size_t)(rows - 7u) * 12u;
}

static void render_bytes(Terminal *terminal, const DetailOptions *options,
                         const SavedPacketDetail *saved, size_t display_limit)
{
    DetailRange selected = {0, 0};
    size_t visible = saved->bytes_count < display_limit ? saved->bytes_count : display_limit;
    (void)printf("Saved packet %" PRIu32 " | raw byte prefix\n", options->selected);
    if (options->field != 0) {
        const DetailField *field = &saved->detail.fields[options->field - 1u];
        selected = field->range;
        (void)printf("Selected field %" PRIu32 ": %s\n", options->field, field->name);
    }
    packet_detail_hex(stdout, saved->bytes, visible, saved->detail.captured, selected);
    (void)fputs("Q, Esc, or Enter closes this view. It also closes automatically.\n", stdout);
    if (fflush(stdout) == 0) {
        wait_for_close(terminal);
    }
}

int packet_detail_command(int argc, char *argv[])
{
    DetailOptions options = {0};
    SavedPacketDetail saved;
    Terminal terminal = {0};
    size_t display_limit = 0;
    uint32_t failed_record;
    const char *error;
    if (!parse_options(&options, argc, argv)) {
        (void)fputs("Usage: wiretap --inspect-record <1..1024> [--field N] [--show-bytes] [--] <file.pcap>\n", stderr);
        return 2;
    }
    if (options.show_bytes) {
        if (!terminal_available() || !raw_terminal_endpoints_match() || !terminal_start(&terminal)) {
            (void)fputs("Wiretap: raw bytes require interactive terminal input and output.\n", stderr);
            return 2;
        }
        if (!confirm_raw_bytes(&terminal, options.selected)) {
            terminal_stop(&terminal);
            (void)puts("Raw bytes were not shown.");
            return 0;
        }
        display_limit = byte_screen_limit();
        if (display_limit == 0 || !raw_screen_type_known() || !terminal_screen_start(&terminal)) {
            terminal_stop(&terminal);
            (void)fputs("Wiretap: the terminal cannot provide a temporary raw byte screen.\n", stderr);
            return 2;
        }
    }
    error = packet_detail_load_saved(options.path, options.selected, options.show_bytes, &saved, &failed_record);
    if (error != NULL) {
        terminal_stop(&terminal);
        if (failed_record != 0) {
            (void)fprintf(stderr, "Wiretap: Packet %" PRIu32 ": %s\n", failed_record, error);
        } else {
            (void)fprintf(stderr, "Wiretap: %s\n", error);
        }
        return 1;
    }
    if ((size_t)options.field > saved.detail.field_count) {
        terminal_stop(&terminal);
        (void)fprintf(stderr, "Wiretap: select a listed field number (this packet has %zu fields).\n",
                      saved.detail.field_count);
        return 2;
    }
    if (options.show_bytes) {
        render_bytes(&terminal, &options, &saved, display_limit);
        terminal_stop(&terminal);
    }
    packet_detail_render(stdout, options.selected, &saved.detail, options.field);
    return ferror(stdout) == 0 && fflush(stdout) == 0 ? 0 : 1;
}
